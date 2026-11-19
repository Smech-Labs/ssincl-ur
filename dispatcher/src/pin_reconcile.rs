//! Standalone provisional-pins reconciler.
//!
//! `provisional_pins.json` advances as a side effect of every publish (see
//! [`crate::publisher_fs::FilesystemPublisher::publish_provisional_pins`]):
//! publishing a build is the only thing that moves a name's pointer forward.
//! Two things can still need a roll with NO new build -- an explicit re-pin to
//! an N-V-R the archive already holds, and a name the registry dropped or whose
//! N-V-R has been retracted out of the archive.
//!
//! This module closes that gap. It is a level-triggered reconcile (the same
//! shape as the bump-watcher ABI-drift reconciler): per registry, compute the
//! pointer the repo should be advertising, compare it against what the
//! registry's primary repo currently advertises in `provisional_pins.json`, and
//! re-roll only when they differ. It builds nothing, and it never advances a
//! name on the strength of a registry N-V-R that has not been built here --
//! that recompute-from-intent is what used to strand a mid-bump package with no
//! current set at all (see [`advance_pins`]).
//!
//! Only each registry's PRIMARY realizing repo is reconciled. Non-primary
//! realizations (successive buildroot legs floored on one another) and seed /
//! scratch repos are deliberately left alone -- their pointer reflects
//! whatever built into them, not the registry's live pins.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use autobuilder_api::StageRepoName;
use pkg_format::floor::Version as PkgVersion;

use crate::Error;
use crate::config::Config;
use crate::publisher::StageRepoPublisher;

/// `name -> (version, release)` -- the dispatcher's current-pointer pin map,
/// the same shape the worker threads into publishing.
pub(crate) type PinMap = BTreeMap<String, (String, u32)>;

/// What a single repo's reconcile did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileAction {
    /// `provisional_pins.json` was re-rolled to the desired map.
    Rerolled,
    /// The desired set is empty but the repo still advertised pins, so the
    /// stale pointer was cleared to an empty map (all names deleted/retracted).
    Cleared,
    /// Already matched the desired map; nothing written.
    Unchanged,
}

/// Outcome of a full [`reconcile_all`] sweep. A robust sweep: a per-repo
/// error is counted and logged, never aborts the remaining repos.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileStats {
    /// Repos whose pointer was re-rolled to match the registry.
    pub rerolled: usize,
    /// Repos whose stale pointer was cleared (registry emptied / all retracted).
    pub cleared: usize,
    /// Repos already matching the registry's current pins.
    pub unchanged: usize,
    /// Repos whose desired-pin computation or publish errored (logged).
    pub errored: usize,
}

/// Reconcile every registry's primary repo. Level-triggered and idempotent:
/// after a normal build (which already published the same map) this is a
/// no-op; it only writes when a registry pin moved with no build.
pub fn reconcile_all(cfg: &Config, publisher: &dyn StageRepoPublisher) -> ReconcileStats {
    let mut stats = ReconcileStats::default();
    for reg in &cfg.registries {
        let Some(sr) = cfg.primary_repo(&reg.name) else {
            continue;
        };
        let desired = match desired_pointer(cfg, &reg.name, &sr.root) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("pin-reconcile: desired pins for registry '{}': {e}", reg.name);
                stats.errored += 1;
                continue;
            }
        };
        let stage_repo = StageRepoName::from(sr.name.as_str());
        match reconcile_repo(publisher, &stage_repo, &sr.root, &desired) {
            Ok(ReconcileAction::Rerolled) => stats.rerolled += 1,
            Ok(ReconcileAction::Cleared) => stats.cleared += 1,
            Ok(ReconcileAction::Unchanged) => stats.unchanged += 1,
            Err(e) => {
                eprintln!("pin-reconcile: re-roll '{}': {e}", sr.name);
                stats.errored += 1;
            }
        }
    }
    stats
}

/// One name's drift between what a repo advertises and what its registry pins.
/// `observed` / `desired` are `None` when the name is absent on that side (a
/// name the registry added, or one it dropped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameDrift {
    pub name: String,
    pub observed: Option<(String, u32)>,
    pub desired: Option<(String, u32)>,
}

/// One repo's drift: the name-level changes that would bring its
/// `provisional_pins.json` in line with its registry. Never empty (a repo with
/// no drift is not reported).
#[derive(Debug, Clone)]
pub struct RepoDrift {
    pub stage_repo: String,
    pub registry: String,
    pub changes: Vec<NameDrift>,
}

/// Result of a read-only [`check_all`] pass.
#[derive(Debug, Clone, Default)]
pub struct CheckReport {
    /// Only the repos that have drift; each carries its name-level changes.
    pub repos: Vec<RepoDrift>,
    /// Repos whose pointer already matches the registry.
    pub in_sync: usize,
    /// Registries whose desired-pin computation failed to load (logged).
    pub errored: usize,
}

impl CheckReport {
    /// Number of drifted repos.
    pub fn drifted(&self) -> usize {
        self.repos.len()
    }
    /// Total name-level changes across all drifted repos.
    pub fn total_changes(&self) -> usize {
        self.repos.iter().map(|r| r.changes.len()).sum()
    }
}

/// Read-only counterpart to [`reconcile_all`]: report per-repo, per-name drift
/// without writing anything. Same iteration (each registry's primary repo) and
/// same desired-pin computation; it just diffs instead of publishing.
pub fn check_all(cfg: &Config) -> CheckReport {
    let mut report = CheckReport::default();
    for reg in &cfg.registries {
        let Some(sr) = cfg.primary_repo(&reg.name) else {
            continue;
        };
        let desired = match desired_pointer(cfg, &reg.name, &sr.root) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("pin-reconcile check: desired pins for registry '{}': {e}", reg.name);
                report.errored += 1;
                continue;
            }
        };
        // No `desired.is_empty()` short-circuit: an emptied repo (registry
        // dropped every name, or all builds retracted) with a stale pointer
        // must still surface -- diff reports each lingering name as removed.
        let changes = diff_pins(&observed_pins(&sr.root), &desired);
        if changes.is_empty() {
            report.in_sync += 1;
        } else {
            report.repos.push(RepoDrift {
                stage_repo: sr.name.clone(),
                registry: reg.name.clone(),
                changes,
            });
        }
    }
    report
}

/// Name-level diff `observed -> desired`, sorted by name, only names that
/// differ (a name present and equal on both sides is omitted).
pub(crate) fn diff_pins(observed: &PinMap, desired: &PinMap) -> Vec<NameDrift> {
    let names: BTreeSet<&String> = observed.keys().chain(desired.keys()).collect();
    names
        .into_iter()
        .filter_map(|name| {
            let o = observed.get(name).cloned();
            let d = desired.get(name).cloned();
            (o != d).then(|| NameDrift {
                name: name.clone(),
                observed: o,
                desired: d,
            })
        })
        .collect()
}

/// Reconcile one repo against its (already built-ness-gated) desired pins:
///
///   - `desired == observed`  -> Unchanged (covers both empty: a fresh repo).
///   - `desired` empty, but the repo still advertises pins -> Cleared: write an
///     empty pointer to retract the stale names (all deleted/retracted).
///   - otherwise               -> Rerolled to `desired`.
///
/// `desired` being *authoritatively* empty is the caller's guarantee:
/// [`desired_pointer`] errors (rather than returning empty) when the built set
/// cannot be read, so a transient `archive.json` read failure never reaches
/// here as an empty map and clears a good pointer.
pub(crate) fn reconcile_repo(
    publisher: &dyn StageRepoPublisher,
    stage_repo: &StageRepoName,
    stage_root: &Path,
    desired: &PinMap,
) -> Result<ReconcileAction, Error> {
    // Pins are not the only thing in that pointer. A repo rename, a re-parent,
    // or joining a stream changes no pin at all, so comparing pins alone left
    // the repo advertising a stale identity and a stale edge until some
    // unrelated build happened to roll -- which for a renamed repo means
    // publishing, signed, the name of a repo that no longer exists.
    //
    // Only when there are pins to publish and a pointer already exists: a repo
    // with nothing built must stay untouched rather than gain a pointer that
    // advertises nothing but its own name, and an emptied one is handled by
    // the clear path below, which drops the stale facts with the stale pins.
    let facts_owed = !desired.is_empty()
        && stage_root.join(repo_server::PROVISIONAL_PINS_FILE).exists()
        && observed_facts(stage_root) != published_facts_of(publisher, stage_repo);
    if !facts_owed && &observed_pins(stage_root) == desired {
        return Ok(ReconcileAction::Unchanged);
    }
    if desired.is_empty() {
        // observed is non-empty (it differs from the empty desired): the repo
        // advertises pins the registry/built-set no longer backs. Clear them.
        publisher.clear_provisional_pins(stage_repo)?;
        return Ok(ReconcileAction::Cleared);
    }
    // Nothing published: a reconcile only carries the pointer forward, retracts,
    // or restates facts. `desired` stands in for the registry map here, and
    // re-merging it inside is a fixed point -- advance_pins already filtered it
    // to names the registry carries and N-V-Rs the archive holds, so each entry
    // re-selects itself.
    publisher.publish_provisional_pins(stage_repo, desired, &PinMap::new())?;
    Ok(ReconcileAction::Rerolled)
}

/// The membership map of `registry`'s pointer: its own recipe pins and
/// nothing from its floor chain. The worker's resolution map overlays the floor
/// too, but a floor name is not this repo's to advertise -- a recipe moved down
/// to the floor would stay pinned here at whatever N-V-R this repo last built.
/// Filesystem I/O (loads the registry), so callers should sweep on an
/// interval, not a tight loop.
pub(crate) fn desired_registry_pins(cfg: &Config, registry: &str) -> Result<PinMap, Error> {
    let rc = cfg
        .registries
        .iter()
        .find(|r| r.name == registry)
        .ok_or_else(|| Error::RegistryUnknown(registry.to_string()))?;
    let reg = autobuilder_deps::load(&rc.local_path)?;
    Ok(reg
        .recipes
        .iter()
        .map(|(name, r)| (name.as_str().to_string(), (r.version.clone(), r.release as u32)))
        .collect())
}

/// Built `(version, release)` pairs per package name, derived from a repo's
/// `archive.json` (its `pkgs/.../pkg-meta` target keys) -- the authority for
/// every N-V-R the repo still holds, current or superseded.
pub(crate) type BuiltSet = BTreeMap<String, BTreeSet<(String, u32)>>;

/// The pointer `stage_root` should advertise for `registry` with no build of
/// its own landing: its on-disk pointer carried forward ([`advance_pins`] with
/// nothing published). The reconciler computes this to decide whether a roll is
/// owed and to report drift; the bytes are re-derived from the same inputs
/// inside `publish_provisional_pins`.
pub(crate) fn desired_pointer(
    cfg: &Config,
    registry: &str,
    stage_root: &Path,
) -> Result<PinMap, Error> {
    let reg = desired_registry_pins(cfg, registry)?;
    let archive = load_archive(stage_root)?;
    let observed = observed_pins(stage_root);
    let pins = advance_pins(&observed, &PinMap::new(), &reg, &archive.built);
    let stream = cfg.stage_repos.iter().find(|r| r.root == stage_root).and_then(|r| r.stream.as_deref());
    let stream_roots = cfg
        .stage_repos
        .iter()
        .filter(|r| stream.is_some() && r.stream.as_deref() == stream)
        .map(|r| r.root.as_path());
    let ceiling = floor_ceiling(stage_root, &pins, stream_roots);
    let (pins, holds) = hold_floor(stage_root, &archive, &observed, pins, ceiling);
    for h in holds {
        eprintln!("pin-reconcile: {}: {h}", stage_root.display());
    }
    Ok(pins)
}

/// The pointer a roll should advertise: the repo's existing pointer merged
/// forward, never recomputed from the registry.
///
/// A name enters the pointer when a build publishes it and leaves only when the
/// registry drops it or its N-V-R leaves the archive. The registry's declared
/// N-V-R is build *intent* -- it moves at the moment a recipe is committed, well
/// before anything is built -- so it reaches the pointer only once that exact
/// N-V-R is in the archive. Recomputing the map from intent is what used to
/// evict a mid-bump name on the next publish of any unrelated package, taking
/// its whole current set (`targets.json` keys and resolve-index both derive from
/// this map) with it.
///
/// Per name `N` the registry still carries:
///
/// ```text
/// published[N]   if this roll published N                   # the only advance
/// registry[N]    else if registry[N] is in the archive       # explicit re-pin / revert
/// observed[N]    else if observed[N] is in the archive       # hold
/// omit N         else
/// ```
///
/// Idempotent: re-running against its own output with nothing published is a
/// fixed point. Monotonic per name in practice, since a revert is a `-release`
/// bump rather than a pointer moving backwards.
pub(crate) fn advance_pins(
    observed: &PinMap,
    published: &PinMap,
    registry: &PinMap,
    built: &BuiltSet,
) -> PinMap {
    let mut out = PinMap::new();
    for name in registry.keys() {
        // A just-published N-V-R is authoritative without consulting the
        // archive: this roll put it there.
        if let Some(nvr) = published.get(name) {
            out.insert(name.clone(), nvr.clone());
            continue;
        }
        let Some(bset) = built.get(name) else {
            continue;
        };
        let held = [registry.get(name), observed.get(name)]
            .into_iter()
            .flatten()
            .find(|nvr| bset.contains(nvr));
        if let Some(nvr) = held {
            out.insert(name.clone(), nvr.clone());
        }
    }
    out
}

/// Read the repo's built N-V-Rs from `metadata/archive.json` -- the FULL
/// published history (its `pkgs/` target keys) less evicted builds, which is
/// the authority for "what has this repo built". Under the current/archive split, `targets.json`
/// carries only the pinned CURRENT set, so it is NOT the built set; archive.json
/// is. Reads our OWN repo, so no signature verification -- just the keys.
///
/// The result distinguishes "no builds" from "could not determine", so an
/// empty built set is only ever *authoritative*:
///   - `archive.json` absent -> `Ok(empty)` (a fresh repo, legitimately nothing
///     built) -- so gating omits everything and a fresh repo stays in sync.
///   - present but unreadable / unparseable -> `Err` -- the caller must NOT
///     treat this as "nothing built" and clear a good pointer.
///   - readable -> `Ok(set)`.
#[cfg(test)]
pub(crate) fn built_nvrs(stage_root: &Path) -> Result<BuiltSet, Error> {
    Ok(load_archive(stage_root)?.built)
}

/// A repo's archive, read once per roll: what it has built, and where each
/// build's `pkg-meta` targets are.
#[derive(Debug, Default)]
pub(crate) struct Archive {
    pub(crate) built: BuiltSet,
    /// `(name, version, release)` -> its `pkgs/.../pkg-meta` target keys.
    metas: BTreeMap<(String, String, u32), Vec<String>>,
}

/// [`built_nvrs`], keeping the target keys for [`hold_floor`].
pub(crate) fn load_archive(stage_root: &Path) -> Result<Archive, Error> {
    let mut out = Archive::default();
    let path = stage_root.join(repo_server::ARCHIVE_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => {
            return Err(Error::Publish {
                message: format!("read {}: {e}", path.display()),
            });
        }
    };
    let doc: serde_json::Value = serde_json::from_slice(&bytes)?;
    let Some(targets) = doc.get("targets").and_then(|t| t.as_object()) else {
        return Err(Error::Publish {
            message: format!("{}: no targets object", path.display()),
        });
    };
    for (key, target) in targets {
        // An evicted build's payload is gone: pinning it would serve a 404.
        if target.pointer(&format!("/custom/{}", repo_layout::TARGET_CUSTOM_EVICTED)).is_some() {
            continue;
        }
        if let Some(t) = repo_layout::parse_pkgs_target_key(key) {
            if let Ok(rel) = t.release.parse::<u32>() {
                out.built.entry(t.name.clone()).or_default().insert((t.version.clone(), rel));
                out.metas.entry((t.name, t.version, rel)).or_default().push(key.clone());
            }
        }
    }
    Ok(out)
}

/// A name a roll would have advanced but held back, because its new build
/// derives a floor on pkg above what the stream's pkg meets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FloorHold {
    pub(crate) name: String,
    pub(crate) wanted: (String, u32),
    pub(crate) floor: PkgVersion,
    pub(crate) ceiling: Option<PkgVersion>,
}

impl std::fmt::Display for FloorHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (v, r) = &self.wanted;
        let ceiling = self.ceiling.map_or_else(|| "no pkg".to_string(), |c| format!("pkg {c}"));
        write!(
            f,
            "holding {} back from {v}-{r}: it needs pkg {} or later and the stream pins {ceiling}",
            self.name, self.floor
        )
    }
}

/// The highest `pkg` pinned across `stream_roots` (the rolling repo and every
/// other repo in its stream), reading the rolling repo's pins as this roll
/// leaves them. `None` when none pins a `pkg` it can read.
pub(crate) fn floor_ceiling<'a>(
    rolling: &Path,
    pins: &PinMap,
    stream_roots: impl IntoIterator<Item = &'a Path>,
) -> Option<PkgVersion> {
    let pkg_of = |p: &PinMap| p.get("pkg").and_then(|(v, _)| PkgVersion::parse_leading(v));
    let others = stream_roots
        .into_iter()
        .filter(|r| *r != rolling)
        .map(|r| pkg_of(&observed_pins(r)));
    others.chain([pkg_of(pins)]).flatten().max()
}

/// The `min_pkg` a repo's pointer states now. Absent or not `x.y.z` reads as
/// none: the client refuses a bad one, and a roll rewrites it.
pub(crate) fn observed_floor(stage_root: &Path) -> Option<PkgVersion> {
    let bytes = std::fs::read(stage_root.join(repo_server::PROVISIONAL_PINS_FILE)).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    doc.get("min_pkg")?.as_str().and_then(PkgVersion::parse_floor)
}

/// Hold back every name `pins` advances past `observed` whose new build
/// derives a floor above the allowance: the stream's pkg, or the floor the
/// repo already states, whichever is higher. A held name keeps its observed
/// N-V-R, or leaves the map when it had none. See
/// docs/design/manifest-schema-register.md, "A floor needs a pkg that meets
/// it".
pub(crate) fn hold_floor(
    stage_root: &Path,
    archive: &Archive,
    observed: &PinMap,
    mut pins: PinMap,
    ceiling: Option<PkgVersion>,
) -> (PinMap, Vec<FloorHold>) {
    let allowance = ceiling.max(observed_floor(stage_root));
    let mut holds = Vec::new();
    let advanced: Vec<(String, (String, u32))> = pins
        .iter()
        .filter(|(n, nvr)| observed.get(*n) != Some(*nvr))
        .map(|(n, nvr)| (n.clone(), nvr.clone()))
        .collect();
    for (name, (v, r)) in advanced {
        let keys = archive.metas.get(&(name.clone(), v.clone(), r));
        let manifests: Vec<pkg_format::Manifest> = keys
            .into_iter()
            .flatten()
            .filter_map(|k| std::fs::read(stage_root.join(k)).ok())
            .filter_map(|b| pkg_format::index::facet(&b).ok())
            .collect();
        let Some(floor) = pkg_format::floor::derive(&pkg_format::floor::Content { manifests: &manifests }) else {
            continue;
        };
        if Some(floor) <= allowance {
            continue;
        }
        match observed.get(&name) {
            Some(held) => pins.insert(name.clone(), held.clone()),
            None => pins.remove(&name),
        };
        holds.push(FloorHold { name, wanted: (v, r), floor, ceiling });
    }
    (pins, holds)
}

/// The repo-level facts the pointer on disk currently advertises:
/// `(stream, name, consumes)`. Absent or malformed -> all empty, which is what
/// a repo that has never rolled advertises.
pub(crate) fn observed_facts(stage_root: &Path) -> (String, String, Vec<String>) {
    let empty = (String::new(), String::new(), Vec::new());
    let Ok(bytes) = std::fs::read(stage_root.join(repo_server::PROVISIONAL_PINS_FILE)) else {
        return empty;
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return empty;
    };
    let s = |k: &str| {
        doc.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let consumes = doc
        .get("consumes")
        .and_then(|c| c.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    (s("stream"), s("name"), consumes)
}

/// What the next roll would advertise, in the same shape as [`observed_facts`].
/// The name is the repo's own, which is why it is not on the publisher seam.
fn published_facts_of(
    publisher: &dyn StageRepoPublisher,
    stage_repo: &StageRepoName,
) -> (String, String, Vec<String>) {
    let (stream, consumes) = publisher.published_facts(stage_repo);
    (stream, stage_repo.as_str().to_string(), consumes)
}

/// Read the pins a repo currently advertises in `provisional_pins.json`.
/// Absent or unreadable/malformed -> an empty map, which forces a re-roll
/// (self-healing: the reconcile rewrites a corrupt or missing pointer).
pub(crate) fn observed_pins(stage_root: &Path) -> PinMap {
    let bytes = match std::fs::read(stage_root.join(repo_server::PROVISIONAL_PINS_FILE)) {
        Ok(b) => b,
        Err(_) => return PinMap::new(),
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return PinMap::new();
    };
    let Some(pins) = doc.get("pins").and_then(|p| p.as_object()) else {
        return PinMap::new();
    };
    let mut out = PinMap::new();
    for (name, entry) in pins {
        let (Some(version), Some(release)) = (
            entry.get("version").and_then(|v| v.as_str()),
            entry.get("release").and_then(|r| r.as_u64()),
        ) else {
            continue;
        };
        out.insert(name.clone(), (version.to_string(), release as u32));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publisher::{PublishItem, PublishOutcome};
    use crate::state::RunRecord;
    use autobuilder_api::RunId;
    use std::sync::Mutex;

    fn pin_map(entries: &[(&str, &str, u32)]) -> PinMap {
        entries
            .iter()
            .map(|(n, v, r)| ((*n).to_string(), ((*v).to_string(), *r)))
            .collect()
    }

    /// Records every `publish_provisional_pins` and `clear_provisional_pins`
    /// call; other trait methods are unreachable in the reconcile path.
    #[derive(Default)]
    struct FakePublisher {
        pins_calls: Mutex<Vec<(String, PinMap)>>,
        clear_calls: Mutex<Vec<String>>,
        /// `(stream, consumes)` this publisher would attach. `None` keeps the
        /// trait default, so every pre-existing test sees the old behaviour.
        facts: Option<(String, Vec<String>)>,
    }

    impl StageRepoPublisher for FakePublisher {
        fn publish_layer(
            &self,
            _stage_repo: &StageRepoName,
            _items: &[PublishItem],
            _run_id: &RunId,
        ) -> Result<PublishOutcome, Error> {
            unreachable!("reconcile never publishes a layer")
        }
        fn published_facts(&self, _stage_repo: &StageRepoName) -> (String, Vec<String>) {
            self.facts.clone().unwrap_or_default()
        }
        fn publish_provisional_pins(
            &self,
            stage_repo: &StageRepoName,
            registry: &PinMap,
            published: &PinMap,
        ) -> Result<(), Error> {
            assert!(published.is_empty(), "a reconcile publishes no artefacts");
            self.pins_calls
                .lock()
                .unwrap()
                .push((stage_repo.as_str().to_string(), registry.clone()));
            Ok(())
        }
        fn clear_provisional_pins(&self, stage_repo: &StageRepoName) -> Result<(), Error> {
            self.clear_calls
                .lock()
                .unwrap()
                .push(stage_repo.as_str().to_string());
            Ok(())
        }
        fn write_run_record(
            &self,
            _stage_repo: &StageRepoName,
            _record: &RunRecord,
        ) -> Result<(), Error> {
            unreachable!("reconcile writes no run record")
        }
    }

    fn write_pins(root: &Path, entries: &[(&str, &str, u32)]) {
        let mut pins = serde_json::Map::new();
        for (n, v, r) in entries {
            pins.insert(
                (*n).to_string(),
                serde_json::json!({ "version": v, "release": r }),
            );
        }
        let doc = serde_json::json!({ "schema": 1, "pins": pins });
        let path = root.join(repo_server::PROVISIONAL_PINS_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
    }

    fn write_pins_with_facts(
        root: &Path,
        entries: &[(&str, &str, u32)],
        stream: &str,
        name: &str,
        consumes: &[&str],
    ) {
        let mut pins = serde_json::Map::new();
        for (n, v, r) in entries {
            pins.insert(
                (*n).to_string(),
                serde_json::json!({ "version": v, "release": r }),
            );
        }
        let doc = serde_json::json!({
            "schema": 1, "pins": pins,
            "stream": stream, "name": name, "consumes": consumes,
        });
        let path = root.join(repo_server::PROVISIONAL_PINS_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
    }

    #[test]
    fn observed_facts_absent_file_is_all_empty() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            observed_facts(tmp.path()),
            (String::new(), String::new(), Vec::new())
        );
    }

    #[test]
    fn observed_facts_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        write_pins_with_facts(tmp.path(), &[], "Sandcastle", "Sandcastle-Base", &["X"]);
        assert_eq!(
            observed_facts(tmp.path()),
            (
                "Sandcastle".to_string(),
                "Sandcastle-Base".to_string(),
                vec!["X".to_string()]
            )
        );
    }

    #[test]
    fn observed_pins_absent_file_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(observed_pins(tmp.path()).is_empty());
    }

    #[test]
    fn observed_pins_round_trips_a_written_pointer() {
        let tmp = tempfile::tempdir().unwrap();
        write_pins(tmp.path(), &[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)]);
        assert_eq!(
            observed_pins(tmp.path()),
            pin_map(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)])
        );
    }

    #[test]
    fn observed_pins_malformed_json_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(repo_server::PROVISIONAL_PINS_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"{not json").unwrap();
        assert!(observed_pins(tmp.path()).is_empty());
    }

    // A rename or a re-parent moves no pin, so pins-only comparison left the
    // repo advertising -- signed -- the name of a repo that no longer exists.
    #[test]
    fn reconcile_repo_rerolls_when_only_the_edge_changed() {
        let tmp = tempfile::tempdir().unwrap();
        write_pins(tmp.path(), &[("acl", "2.3.2", 7)]);
        let pub_ = FakePublisher {
            facts: Some((String::new(), vec!["Sandcastle-Base".to_string()])),
            ..Default::default()
        };
        let action = reconcile_repo(
            &pub_,
            &StageRepoName::from("Sandcastle-Common"),
            tmp.path(),
            &pin_map(&[("acl", "2.3.2", 7)]),
        )
        .unwrap();
        assert_eq!(action, ReconcileAction::Rerolled);
        assert_eq!(pub_.pins_calls.lock().unwrap().len(), 1);
    }

    // Joining a stream changes no pin either.
    #[test]
    fn reconcile_repo_rerolls_when_only_the_stream_changed() {
        let tmp = tempfile::tempdir().unwrap();
        write_pins(tmp.path(), &[("acl", "2.3.2", 7)]);
        let pub_ = FakePublisher {
            facts: Some(("Sandcastle".to_string(), Vec::new())),
            ..Default::default()
        };
        let action = reconcile_repo(
            &pub_,
            &StageRepoName::from("Base"),
            tmp.path(),
            &pin_map(&[("acl", "2.3.2", 7)]),
        )
        .unwrap();
        assert_eq!(action, ReconcileAction::Rerolled);
    }

    // Steady state must stay quiet: a repo already advertising its own facts
    // and pins must not re-roll on every sweep, or the TUF version and every
    // client's cache churn forever.
    #[test]
    fn reconcile_repo_is_unchanged_once_the_facts_match() {
        let tmp = tempfile::tempdir().unwrap();
        write_pins_with_facts(
            tmp.path(),
            &[("acl", "2.3.2", 7)],
            "Sandcastle",
            "Sandcastle-Common",
            &["Sandcastle-Base"],
        );
        let pub_ = FakePublisher {
            facts: Some((
                "Sandcastle".to_string(),
                vec!["Sandcastle-Base".to_string()],
            )),
            ..Default::default()
        };
        let action = reconcile_repo(
            &pub_,
            &StageRepoName::from("Sandcastle-Common"),
            tmp.path(),
            &pin_map(&[("acl", "2.3.2", 7)]),
        )
        .unwrap();
        assert_eq!(action, ReconcileAction::Unchanged);
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
    }

    // An emptied registry clears the pointer even when facts are owed:
    // clearing drops the stale facts along with the stale pins, so re-rolling
    // first to publish an identity that is about to be discarded is wasted
    // work and an extra TUF version for every client to fetch.
    #[test]
    fn reconcile_repo_clears_an_emptied_pointer_even_when_facts_are_owed() {
        let tmp = tempfile::tempdir().unwrap();
        write_pins(tmp.path(), &[("acl", "2.3.2", 7)]);
        let pub_ = FakePublisher {
            facts: Some(("Sandcastle".to_string(), Vec::new())),
            ..Default::default()
        };
        let action =
            reconcile_repo(&pub_, &StageRepoName::from("Base"), tmp.path(), &PinMap::new())
                .unwrap();
        assert_eq!(action, ReconcileAction::Cleared);
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
    }

    // A repo with nothing built must not gain a pointer that advertises
    // nothing but its own name, which is what an unguarded facts check did.
    #[test]
    fn reconcile_repo_leaves_a_repo_with_no_pointer_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let pub_ = FakePublisher {
            facts: Some(("Sandcastle".to_string(), Vec::new())),
            ..Default::default()
        };
        let action =
            reconcile_repo(&pub_, &StageRepoName::from("Base"), tmp.path(), &PinMap::new())
                .unwrap();
        assert_eq!(action, ReconcileAction::Unchanged);
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
        assert!(pub_.clear_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn reconcile_repo_empty_desired_and_empty_observed_is_unchanged() {
        // Fresh repo: nothing built, nothing advertised. No write, no clear.
        let tmp = tempfile::tempdir().unwrap();
        let pub_ = FakePublisher::default();
        let action = reconcile_repo(
            &pub_,
            &StageRepoName::from("Base"),
            tmp.path(),
            &PinMap::new(),
        )
        .unwrap();
        assert_eq!(action, ReconcileAction::Unchanged);
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
        assert!(pub_.clear_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn reconcile_repo_empty_desired_with_stale_pointer_clears_it() {
        // The registry emptied (or all builds retracted) but the repo still
        // advertises pins: clear the stale pointer, do not re-roll.
        let tmp = tempfile::tempdir().unwrap();
        write_pins(tmp.path(), &[("acl", "2.3.2", 7)]);
        let pub_ = FakePublisher::default();
        let action = reconcile_repo(
            &pub_,
            &StageRepoName::from("Base"),
            tmp.path(),
            &PinMap::new(),
        )
        .unwrap();
        assert_eq!(action, ReconcileAction::Cleared);
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
        assert_eq!(pub_.clear_calls.lock().unwrap().as_slice(), &["Base".to_string()]);
    }

    #[test]
    fn reconcile_repo_matching_pointer_is_unchanged() {
        // The fixture states the repo's own name because every live pointer
        // now carries it; without it the pointer is genuinely out of date.
        let tmp = tempfile::tempdir().unwrap();
        write_pins_with_facts(tmp.path(), &[("acl", "2.3.2", 7)], "", "Base", &[]);
        let pub_ = FakePublisher::default();
        let action = reconcile_repo(
            &pub_,
            &StageRepoName::from("Base"),
            tmp.path(),
            &pin_map(&[("acl", "2.3.2", 7)]),
        )
        .unwrap();
        assert_eq!(action, ReconcileAction::Unchanged);
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn reconcile_repo_drifted_pointer_is_rerolled_with_desired() {
        let tmp = tempfile::tempdir().unwrap();
        // Repo advertises the old release; registry has re-pinned to a newer
        // one with no build having landed yet.
        write_pins(tmp.path(), &[("acl", "2.3.2", 7)]);
        let desired = pin_map(&[("acl", "2.3.2", 8)]);
        let pub_ = FakePublisher::default();
        let action =
            reconcile_repo(&pub_, &StageRepoName::from("Base"), tmp.path(), &desired).unwrap();
        assert_eq!(action, ReconcileAction::Rerolled);
        let calls = pub_.pins_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "Base");
        assert_eq!(calls[0].1, desired);
    }

    #[test]
    fn reconcile_repo_absent_pointer_is_rerolled() {
        let tmp = tempfile::tempdir().unwrap();
        let desired = pin_map(&[("acl", "2.3.2", 7)]);
        let pub_ = FakePublisher::default();
        let action =
            reconcile_repo(&pub_, &StageRepoName::from("Base"), tmp.path(), &desired).unwrap();
        assert_eq!(action, ReconcileAction::Rerolled);
        assert_eq!(pub_.pins_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn diff_pins_reports_added_removed_and_changed_only() {
        let observed = pin_map(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3), ("bc", "1.07", 2)]);
        // acl release bumped, attr unchanged, bc removed, sed added.
        let desired = pin_map(&[("acl", "2.3.2", 8), ("attr", "2.5.2", 3), ("sed", "4.9", 1)]);
        let changes = diff_pins(&observed, &desired);
        assert_eq!(
            changes,
            vec![
                NameDrift {
                    name: "acl".into(),
                    observed: Some(("2.3.2".into(), 7)),
                    desired: Some(("2.3.2".into(), 8)),
                },
                NameDrift {
                    name: "bc".into(),
                    observed: Some(("1.07".into(), 2)),
                    desired: None,
                },
                NameDrift {
                    name: "sed".into(),
                    observed: None,
                    desired: Some(("4.9".into(), 1)),
                },
            ]
        );
    }

    #[test]
    fn diff_pins_identical_maps_have_no_changes() {
        let m = pin_map(&[("acl", "2.3.2", 7)]);
        assert!(diff_pins(&m, &m).is_empty());
    }

    fn built(entries: &[(&str, &str, u32)]) -> BuiltSet {
        let mut b = BuiltSet::new();
        for (n, v, r) in entries {
            b.entry((*n).to_string())
                .or_default()
                .insert(((*v).to_string(), *r));
        }
        b
    }

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A registry at `<root>/<name>/` pinning each recipe at `version-release`.
    fn write_registry(root: &Path, name: &str, recipes: &[(&str, &str, u32)]) -> std::path::PathBuf {
        let dir = root.join(name);
        let entries: String = recipes
            .iter()
            .map(|(r, _, _)| format!("\n[[recipe]]\npath = \"recipes/{r}\"\n"))
            .collect();
        let write = |p: &Path, body: &str| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write(
            &dir.join("registry.toml"),
            &format!(
                "[registry]\nname = \"{name}\"\nrequire_pins = false\n{entries}"
            ),
        );
        for (r, v, rel) in recipes {
            write(
                &dir.join("recipes").join(r).join("recipe.toml"),
                &format!(
                    "[recipe]\nname = \"{r}\"\nversion = \"{v}\"\nrelease = {rel}\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://e.invalid/{r}.tgz\"\nsha256 = \"{SHA}\"\nunpack_to = \".\"\n"
                ),
            );
        }
        dir
    }

    fn write_archive(root: &Path, entries: &[(&str, &str, u32)]) {
        let targets: serde_json::Map<String, serde_json::Value> = entries
            .iter()
            .map(|(n, v, r)| {
                (
                    format!("pkgs/{n}/bin/{v}/{r}/x86_64/pkg-meta"),
                    serde_json::json!({}),
                )
            })
            .collect();
        let path = root.join(repo_server::ARCHIVE_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            serde_json::to_vec(&serde_json::json!({"schema": 1, "targets": targets})).unwrap(),
        )
        .unwrap();
    }

    fn config(registries: Vec<crate::config::RegistryConfig>, stage_repos: Vec<crate::StageRepoConfig>) -> Config {
        Config {
            socket_path: std::path::PathBuf::from("/tmp/api.sock"),
            state_dir: std::path::PathBuf::from("/tmp/state"),
            cache_dir: std::path::PathBuf::from("/tmp/cache"),
            max_parallel_builds: 1,
            worker_mode: crate::WorkerMode::Noop,
            worker_run_pipeline: false,
            auth_verify_key_hex: "00".repeat(32),
            registries,
            stage_repos,
            scratch_buildroot_repo: "stage0".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: None,
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: Default::default(),
            interrupt_retry_cap: 3,
            trust: Default::default(),
            alerts: Default::default(),
            repro_tests: Default::default(),
            package_tests: Default::default(),
            retention: Default::default(),
            converge: Default::default(),
            federation: Default::default(),
            compose: Default::default(),
            trust_key_dir: None,
        }
    }

    /// A registry pinning `acl` at 2.4.0-1 with only 2.3.2-7 in the archive and
    /// the pointer already on 2.3.2-7: the live samba shape, end to end through
    /// the config-driven entry point.
    fn mid_bump_cfg(tmp: &Path) -> (Config, std::path::PathBuf) {
        let reg_dir = write_registry(tmp, "base-reg", &[("acl", "2.4.0", 1)]);
        let repo_root = tmp.join("Base");
        write_archive(&repo_root, &[("acl", "2.3.2", 7)]);
        write_pins_with_facts(&repo_root, &[("acl", "2.3.2", 7)], "", "Base", &[]);
        let cfg = config(
            vec![crate::config::RegistryConfig {
                name: "base".into(),
                git_url: "https://example.invalid/r".into(),
                local_path: reg_dir,
                default_mode: crate::BuildMode::Release,
                closure: None,
            }],
            vec![crate::StageRepoConfig {
                name: "Base".into(),
                root: repo_root.clone(),
                trust_root_path: std::path::PathBuf::from("/t.root.json"),
                realizes: Some("base".into()),
                primary: true,
                ..Default::default()
            }],
        );
        (cfg, repo_root)
    }

    #[test]
    fn desired_pointer_holds_the_built_nvr_the_registry_has_moved_past() {
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, repo_root) = mid_bump_cfg(tmp.path());
        assert_eq!(
            desired_pointer(&cfg, "base", &repo_root).unwrap(),
            pin_map(&[("acl", "2.3.2", 7)]),
            "the registry is at 2.4.0-1 with nothing built; the pointer holds"
        );
    }

    // The whole point: a mid-bump name is steady state, not drift. A sweep that
    // reported it would re-roll the pointer on every pass for the life of the
    // build, and before the merge-forward it re-rolled it to nothing.
    #[test]
    fn a_mid_bump_name_is_not_drift_and_the_sweep_stays_quiet() {
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, _) = mid_bump_cfg(tmp.path());
        assert_eq!(check_all(&cfg).drifted(), 0);

        let pub_ = FakePublisher::default();
        let stats = reconcile_all(&cfg, &pub_);
        assert_eq!(stats.unchanged, 1);
        assert_eq!(stats.rerolled, 0);
        assert_eq!(stats.cleared, 0, "a bump in flight must never clear a name");
        assert!(pub_.pins_calls.lock().unwrap().is_empty());
        assert!(pub_.clear_calls.lock().unwrap().is_empty());
    }

    // The live Common/sqlite shape: sqlite moved from common down to base, so
    // common's registry no longer carries it, but Common's archive still holds
    // the 3.53.4-2 it built. Base carrying the name must not keep it pinned in
    // Common -- a floor registry is never a member of this repo's pointer.
    #[test]
    fn a_recipe_moved_to_the_floor_leaves_the_pointer() {
        let tmp = tempfile::tempdir().unwrap();
        let base_reg = write_registry(tmp.path(), "base-reg", &[("sqlite", "3.53.4", 6)]);
        let common_reg = write_registry(tmp.path(), "common-reg", &[("zlib", "1.3.1", 2)]);
        let common_root = tmp.path().join("Common");
        write_archive(&common_root, &[("sqlite", "3.53.4", 2), ("zlib", "1.3.1", 2)]);
        write_pins_with_facts(
            &common_root,
            &[("sqlite", "3.53.4", 2), ("zlib", "1.3.1", 2)],
            "",
            "Common",
            &[],
        );
        let reg = |name: &str, local_path| crate::config::RegistryConfig {
            name: name.into(),
            git_url: "https://example.invalid/r".into(),
            local_path,
            default_mode: crate::BuildMode::Release,
            closure: None,
        };
        let cfg = config(
            vec![reg("common", common_reg), reg("base", base_reg)],
            vec![
                crate::StageRepoConfig {
                    name: "Common".into(),
                    root: common_root.clone(),
                    trust_root_path: std::path::PathBuf::from("/t.root.json"),
                    realizes: Some("common".into()),
                    primary: true,
                    buildroot_repo: Some("Base".into()),
                    ..Default::default()
                },
                crate::StageRepoConfig {
                    name: "Base".into(),
                    root: tmp.path().join("Base"),
                    trust_root_path: std::path::PathBuf::from("/t.root.json"),
                    realizes: Some("base".into()),
                    primary: true,
                    ..Default::default()
                },
            ],
        );
        assert_eq!(
            desired_pointer(&cfg, "common", &common_root).unwrap(),
            pin_map(&[("zlib", "1.3.1", 2)]),
        );
        let drift = check_all(&cfg);
        assert_eq!(drift.drifted(), 1);
        assert_eq!(
            drift.repos[0].changes,
            vec![NameDrift {
                name: "sqlite".into(),
                observed: Some(("3.53.4".into(), 2)),
                desired: None,
            }]
        );
    }

    #[test]
    fn advance_takes_what_the_roll_published() {
        let out = advance_pins(
            &PinMap::new(),
            &pin_map(&[("acl", "2.3.2", 7)]),
            &pin_map(&[("acl", "2.3.2", 7)]),
            &BuiltSet::new(),
        );
        // Not yet in the built set -- this roll is what puts it there.
        assert_eq!(out, pin_map(&[("acl", "2.3.2", 7)]));
    }

    #[test]
    fn advance_holds_the_pointer_when_the_registry_bumped_past_the_build() {
        // The samba case: registry at 2.4.0 (unbuilt), pointer at 2.3.2-7,
        // this roll published something else entirely. Hold 2.3.2-7 -- dropping
        // it takes the name's whole current set with it.
        let out = advance_pins(
            &pin_map(&[("acl", "2.3.2", 7)]),
            &PinMap::new(),
            &pin_map(&[("acl", "2.4.0", 1)]),
            &built(&[("acl", "2.3.2", 7)]),
        );
        assert_eq!(out, pin_map(&[("acl", "2.3.2", 7)]));
    }

    #[test]
    fn advance_moves_to_the_registry_pin_once_that_nvr_is_archived() {
        // A re-pin with no build of its own: the registry wins because the
        // N-V-R is there to serve. Covers a revert to an earlier release.
        let out = advance_pins(
            &pin_map(&[("acl", "2.3.2", 8)]),
            &PinMap::new(),
            &pin_map(&[("acl", "2.3.2", 7)]),
            &built(&[("acl", "2.3.2", 7), ("acl", "2.3.2", 8)]),
        );
        assert_eq!(out, pin_map(&[("acl", "2.3.2", 7)]));
    }

    #[test]
    fn advance_omits_a_name_that_has_never_built_here() {
        let out = advance_pins(
            &PinMap::new(),
            &PinMap::new(),
            &pin_map(&[("acl", "2.3.2", 7)]),
            &BuiltSet::new(),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn advance_drops_a_name_the_registry_no_longer_carries() {
        // Recipe deleted: membership is the registry's call, so the name goes
        // even though the pointer and the archive still have it.
        let out = advance_pins(
            &pin_map(&[("acl", "2.3.2", 7)]),
            &PinMap::new(),
            &PinMap::new(),
            &built(&[("acl", "2.3.2", 7)]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn advance_drops_a_held_nvr_that_left_the_archive() {
        // Retracted or GC'd out from under the pointer: there is nothing to
        // serve, so the stale pointer must not keep naming it.
        let out = advance_pins(
            &pin_map(&[("acl", "2.3.2", 7)]),
            &PinMap::new(),
            &pin_map(&[("acl", "2.4.0", 1)]),
            &built(&[("acl", "2.5.0", 1)]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn advance_is_a_fixed_point_on_its_own_output() {
        let reg = pin_map(&[("acl", "2.4.0", 1), ("attr", "2.5.2", 3)]);
        let b = built(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)]);
        let once = advance_pins(&pin_map(&[("acl", "2.3.2", 7)]), &PinMap::new(), &reg, &b);
        let twice = advance_pins(&once, &PinMap::new(), &reg, &b);
        assert_eq!(once, twice);
        assert_eq!(once, pin_map(&[("acl", "2.3.2", 7), ("attr", "2.5.2", 3)]));
    }

    #[test]
    fn built_nvrs_reads_pkgs_keys_and_ignores_non_pkgs() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("metadata")).unwrap();
        let doc = serde_json::json!({
            "schema": 1,
            "targets": {
                "pkgs/acl/bin/2.3.2/7/x86_64/pkg-meta": {},
                "pkgs/acl/lib/2.3.2/7/x86_64/pkg-meta": {},
                "pkgs/attr/bin/2.5.2/3/x86_64/pkg-meta": {},
                "metadata/provisional_pins.json": {},
            }
        });
        std::fs::write(
            tmp.path().join(repo_server::ARCHIVE_FILE),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();
        let b = built_nvrs(tmp.path()).unwrap();
        assert_eq!(b.get("acl").unwrap().len(), 1); // deduped across subpkgs
        assert!(b["acl"].contains(&("2.3.2".to_string(), 7)));
        assert!(b["attr"].contains(&("2.5.2".to_string(), 3)));
        assert!(!b.contains_key("provisional_pins.json"));
    }

    #[test]
    fn built_nvrs_leaves_out_an_evicted_build() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("metadata")).unwrap();
        let doc = serde_json::json!({
            "schema": 1,
            "targets": {
                "pkgs/acl/bin/2.3.2/6/x86_64/pkg-meta": {"custom": {"evicted": "2026-10-31T00:00:00Z"}},
                "pkgs/acl/bin/2.3.2/7/x86_64/pkg-meta": {"custom": {"payload_size": 1}},
            }
        });
        std::fs::write(
            tmp.path().join(repo_server::ARCHIVE_FILE),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();
        let b = built_nvrs(tmp.path()).unwrap();
        assert_eq!(b["acl"], [("2.3.2".to_string(), 7)].into());
    }

    #[test]
    fn built_nvrs_absent_archive_is_ok_empty() {
        // Absent archive.json (fresh repo) is authoritatively "nothing built",
        // not an error -- so a fresh repo holds nothing and stays in sync.
        let tmp = tempfile::tempdir().unwrap();
        assert!(built_nvrs(tmp.path()).unwrap().is_empty());
    }

    // Only a MISSING archive.json means "fresh repo, nothing built". Any other
    // read failure must surface as an error: a caller that takes it for an empty
    // archive writes a pointer holding nothing but the current roll's own names.
    #[test]
    fn built_nvrs_unreadable_archive_is_an_error_not_a_fresh_repo() {
        let tmp = tempfile::tempdir().unwrap();
        // A directory where the file belongs: read(2) fails with EISDIR, which
        // is emphatically not NotFound.
        std::fs::create_dir_all(tmp.path().join(repo_server::ARCHIVE_FILE)).unwrap();
        assert!(built_nvrs(tmp.path()).is_err());
    }

    #[test]
    fn built_nvrs_corrupt_archive_errors_not_empty() {
        // A present-but-unreadable archive.json must NOT look like "nothing
        // built" (that would clear a good pointer); it errors.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("metadata")).unwrap();
        std::fs::write(tmp.path().join(repo_server::ARCHIVE_FILE), b"{not json").unwrap();
        assert!(built_nvrs(tmp.path()).is_err());
    }

    #[test]
    fn downgrade_repin_is_a_reroll() {
        // The pin moved DOWN (release 8 -> 7): still just "move to current".
        let tmp = tempfile::tempdir().unwrap();
        write_pins(tmp.path(), &[("acl", "2.3.2", 8)]);
        let desired = pin_map(&[("acl", "2.3.2", 7)]);
        let pub_ = FakePublisher::default();
        let action =
            reconcile_repo(&pub_, &StageRepoName::from("Base"), tmp.path(), &desired).unwrap();
        assert_eq!(action, ReconcileAction::Rerolled);
        assert_eq!(pub_.pins_calls.lock().unwrap()[0].1, desired);
    }

    fn floor_manifest(name: &str, subpkg: &str, version: &str, release: u32) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: SHA.into(), size: 1 },
            deps: Default::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature { algorithm: "ed25519".into(), public_key: "00".repeat(32), value: "00".repeat(64) },
        }
    }

    /// A repo whose archive holds `entries` as `(name, subpkg, version,
    /// release)` pkg-metas, pinning `pins` and stating `min_pkg`.
    fn floor_repo(
        root: &Path,
        entries: &[(&str, &str, &str, u32)],
        pins: &[(&str, &str, u32)],
        min_pkg: Option<&str>,
    ) -> Archive {
        let mut targets = serde_json::Map::new();
        for (n, sub, v, r) in entries {
            let key = format!("pkgs/{n}/{sub}/{v}/{r}/x86_64/pkg-meta");
            let m = floor_manifest(n, sub, v, *r);
            let path = root.join(&key);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, pkg_format::canonical_bytes(&m)).unwrap();
            targets.insert(key, serde_json::json!({}));
        }
        let path = root.join(repo_server::ARCHIVE_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&serde_json::json!({"targets": targets})).unwrap()).unwrap();
        write_pins(root, pins);
        if let Some(f) = min_pkg {
            let p = root.join(repo_server::PROVISIONAL_PINS_FILE);
            let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            doc["min_pkg"] = f.into();
            std::fs::write(&p, serde_json::to_vec(&doc).unwrap()).unwrap();
        }
        load_archive(root).unwrap()
    }

    const LOCALE_GLIBC: &[(&str, &str, &str, u32)] = &[
        ("glibc", "lib", "2.44", 14),
        ("glibc", "lib", "2.44", 15),
        ("glibc", "locale/af", "2.44", 15),
        ("zlib", "lib", "1.3", 2),
    ];

    #[test]
    fn a_roll_holds_a_name_whose_new_build_needs_a_newer_pkg_than_the_stream_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let observed = pin_map(&[("glibc", "2.44", 14)]);
        let archive = floor_repo(tmp.path(), LOCALE_GLIBC, &[("glibc", "2.44", 14)], None);
        let advanced = pin_map(&[("glibc", "2.44", 15), ("zlib", "1.3", 2)]);
        let low = Some(PkgVersion(0, 0, 83));
        let (pins, holds) = hold_floor(tmp.path(), &archive, &observed, advanced.clone(), low);
        assert_eq!(pins, pin_map(&[("glibc", "2.44", 14), ("zlib", "1.3", 2)]), "the rest of the roll goes on");
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].floor, PkgVersion(0, 0, 84));
        assert_eq!(
            holds[0].to_string(),
            "holding glibc back from 2.44-15: it needs pkg 0.0.84 or later and the stream pins pkg 0.0.83"
        );

        let (pins, holds) = hold_floor(tmp.path(), &archive, &observed, advanced.clone(), Some(PkgVersion(0, 0, 84)));
        assert_eq!((pins, holds), (advanced, vec![]), "a pkg at the floor lets it through");
    }

    #[test]
    fn a_new_name_needing_a_newer_pkg_stays_out_and_no_pkg_is_no_ceiling() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = floor_repo(tmp.path(), LOCALE_GLIBC, &[], None);
        let (pins, holds) = hold_floor(tmp.path(), &archive, &PinMap::new(), pin_map(&[("glibc", "2.44", 15)]), None);
        assert!(pins.is_empty(), "{pins:?}");
        assert_eq!(holds[0].to_string(), "holding glibc back from 2.44-15: it needs pkg 0.0.84 or later and the stream pins no pkg");
    }

    #[test]
    fn a_floor_the_repo_already_states_does_not_freeze_it() {
        let tmp = tempfile::tempdir().unwrap();
        let observed = pin_map(&[("glibc", "2.44", 14)]);
        let archive = floor_repo(tmp.path(), LOCALE_GLIBC, &[("glibc", "2.44", 14)], Some("0.0.84"));
        let advanced = pin_map(&[("glibc", "2.44", 15)]);
        let (pins, holds) = hold_floor(tmp.path(), &archive, &observed, advanced.clone(), None);
        assert_eq!((pins, holds), (advanced, vec![]));
    }

    #[test]
    fn the_ceiling_is_the_highest_pkg_in_the_stream_as_this_roll_leaves_it() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write_pins(a.path(), &[("pkg", "1.0.6", 1)]);
        write_pins(b.path(), &[("pkg", "1.0.7", 1)]);
        let roots = [a.path(), b.path()];
        let none = PinMap::new();
        assert_eq!(floor_ceiling(a.path(), &none, roots), Some(PkgVersion(1, 0, 7)));
        assert_eq!(floor_ceiling(b.path(), &none, roots), Some(PkgVersion(1, 0, 6)), "the rolling repo's own pins replace its pointer");
        assert_eq!(floor_ceiling(b.path(), &pin_map(&[("pkg", "1.1.0", 1)]), roots), Some(PkgVersion(1, 1, 0)));
        assert_eq!(floor_ceiling(a.path(), &none, [a.path()]), None);
    }

    #[test]
    fn desired_pointer_holds_what_the_stream_pkg_cannot_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut cfg, root) = mid_bump_cfg(tmp.path());
        cfg.registries[0].local_path = write_registry(tmp.path(), "glibc-reg", &[("glibc", "2.44", 15)]);
        floor_repo(&root, LOCALE_GLIBC, &[("glibc", "2.44", 14)], None);
        assert_eq!(desired_pointer(&cfg, "base", &root).unwrap(), pin_map(&[("glibc", "2.44", 14)]));
        assert_eq!(check_all(&cfg).drifted(), 0, "a held name is not drift, so the sweep stays quiet");

        let common = tmp.path().join("Common");
        write_pins(&common, &[("pkg", "0.0.84", 1)]);
        cfg.stage_repos[0].stream = Some("Sandcastle".into());
        cfg.stage_repos.push(crate::StageRepoConfig {
            name: "Common".into(),
            root: common,
            stream: Some("Sandcastle".into()),
            ..Default::default()
        });
        assert_eq!(
            desired_pointer(&cfg, "base", &root).unwrap(),
            pin_map(&[("glibc", "2.44", 15)]),
            "once the stream pins a pkg that meets it, the hold lifts"
        );
    }

}
