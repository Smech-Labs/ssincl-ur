//! Standalone provisional-pins reconciler.
//!
//! `provisional_pins.json` is refreshed as a side effect of every publish
//! (see [`crate::publisher_fs::FilesystemPublisher::publish_provisional_pins`]).
//! That keeps the pointer fresh whenever a build lands. But a registry pin can
//! move with NO new build -- a re-pin to a version already built, including a
//! downgrade -- and until the next build the repo's pointer lags.
//!
//! This module closes that gap. It is a level-triggered reconcile (the same
//! shape as the bump-watcher ABI-drift reconciler): per registry, compute the
//! desired current-version pin map, compare it against what the registry's
//! primary repo currently advertises in `provisional_pins.json`, and re-roll
//! the pointer only when they differ. It builds nothing.
//!
//! Only each registry's PRIMARY realizing repo is reconciled. Non-primary
//! realizations (successive buildroot legs floored on one another) and seed /
//! scratch repos are deliberately left alone -- their pointer reflects
//! whatever built into them, not the registry's live pins.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use autobuilder_api::StageRepoName;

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
        let desired = match desired_gated(cfg, &reg.name, &sr.root) {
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
        let desired = match desired_gated(cfg, &reg.name, &sr.root) {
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
/// [`desired_gated`] errors (rather than returning empty) when the built set
/// cannot be read, so a transient `targets.json` read failure never reaches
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
    publisher.publish_provisional_pins(stage_repo, desired)?;
    Ok(ReconcileAction::Rerolled)
}

/// The desired current-version pin map for `registry`: its floor chain
/// overlaid by its own recipe pins. Mirrors the worker's
/// `canonical_pins` (see `worker_pipeline.rs`) so a build's published pointer
/// and this reconcile agree -- keep the two in sync. Filesystem I/O (loads the
/// registry), so callers should sweep on an interval, not a tight loop.
pub(crate) fn desired_registry_pins(cfg: &Config, registry: &str) -> Result<PinMap, Error> {
    let rc = cfg
        .registries
        .iter()
        .find(|r| r.name == registry)
        .ok_or_else(|| Error::RegistryUnknown(registry.to_string()))?;
    // The registry's primary realizer is the target repo whose floor chain
    // supplies the consumed pins (empty when it has no realizer).
    let target_repo = crate::config::primary_repo_for(&cfg.stage_repos, registry)
        .map(|s| s.name.clone())
        .unwrap_or_else(|| registry.to_string());
    let mut pins = crate::worker_pipeline::consumed_registry_pins(
        &cfg.registries,
        &cfg.stage_repos,
        &target_repo,
    );
    let reg = autobuilder_deps::load(&rc.local_path)?;
    for (name, r) in &reg.recipes {
        pins.insert(name.as_str().to_string(), (r.version.clone(), r.release as u32));
    }
    Ok(pins)
}

/// Built `(version, release)` pairs per package name, derived from a repo's
/// signed `targets.json` (its `pkgs/.../pkg-meta` target keys) -- the authority
/// for what the repo can actually serve right now.
pub(crate) type BuiltSet = BTreeMap<String, BTreeSet<(String, u32)>>;

/// The gated desired pin map for `registry` as published to `stage_root`: the
/// registry's current pins clamped to what the repo has built ([`gate_pins`]).
pub(crate) fn desired_gated(
    cfg: &Config,
    registry: &str,
    stage_root: &Path,
) -> Result<PinMap, Error> {
    let raw = desired_registry_pins(cfg, registry)?;
    Ok(gate_pins(&raw, &built_nvrs(stage_root)?))
}

/// Clamp raw registry pins to what the repo has actually built (built-ness
/// gating). Per name `N` pinned by the registry at `(V, R)`:
///
///   - `(V, R)` built           -> `(V, R)`
///   - `(V, r)` built for some r -> `(V, max r)`   (pinned version built, older release)
///   - else                      -> omit `N`       (pinned version not built here yet)
///
/// It never advertises an unbuilt N-V-R, and never a version other than the
/// registry's current pin (so a downgrade to an unbuilt version omits rather
/// than falling back to a higher built version). See docs/design/repo.md
/// "Producing the provisional set". Idempotent: gating an already-gated map
/// against the same built set is a fixed point.
pub(crate) fn gate_pins(raw: &PinMap, built: &BuiltSet) -> PinMap {
    let mut out = PinMap::new();
    for (name, (version, release)) in raw {
        let Some(bset) = built.get(name) else {
            continue;
        };
        if bset.contains(&(version.clone(), *release)) {
            out.insert(name.clone(), (version.clone(), *release));
        } else if let Some(max_r) = bset
            .iter()
            .filter(|(v, _)| v == version)
            .map(|(_, r)| *r)
            .max()
        {
            out.insert(name.clone(), (version.clone(), max_r));
        }
    }
    out
}

/// Read the repo's built N-V-Rs from `metadata/archive.json` -- the FULL
/// published history (its `pkgs/` target keys), which is the authority for
/// "what has this repo built". Under the current/archive split, `targets.json`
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
pub(crate) fn built_nvrs(stage_root: &Path) -> Result<BuiltSet, Error> {
    let mut out: BuiltSet = BTreeMap::new();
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
    for key in targets.keys() {
        if let Some(t) = repo_layout::parse_pkgs_target_key(key) {
            if let Ok(rel) = t.release.parse::<u32>() {
                out.entry(t.name).or_default().insert((t.version, rel));
            }
        }
    }
    Ok(out)
}

/// Read the pins a repo currently advertises in `provisional_pins.json`.
/// Absent or unreadable/malformed -> an empty map, which forces a re-roll
/// (self-healing: the reconcile rewrites a corrupt or missing pointer).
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
            pins: &PinMap,
        ) -> Result<(), Error> {
            self.pins_calls
                .lock()
                .unwrap()
                .push((stage_repo.as_str().to_string(), pins.clone()));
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

    #[test]
    fn gate_exact_registry_pin_when_built() {
        let raw = pin_map(&[("acl", "2.3.2", 7)]);
        let b = built(&[("acl", "2.3.2", 7)]);
        assert_eq!(gate_pins(&raw, &b), pin_map(&[("acl", "2.3.2", 7)]));
    }

    #[test]
    fn gate_clamps_to_built_release_when_registry_release_unbuilt() {
        // Registry pinned 2.3.2-8, repo built 2.3.2-7 -> clamp to 7 (the lag).
        let raw = pin_map(&[("acl", "2.3.2", 8)]);
        let b = built(&[("acl", "2.3.2", 7)]);
        assert_eq!(gate_pins(&raw, &b), pin_map(&[("acl", "2.3.2", 7)]));
    }

    #[test]
    fn gate_omits_name_when_pinned_version_unbuilt() {
        // Registry bumped to 2.4.0 (unbuilt); only 2.3.2 is built -> omit acl,
        // never advertise a version other than the registry's current pin.
        let raw = pin_map(&[("acl", "2.4.0", 1)]);
        let b = built(&[("acl", "2.3.2", 7)]);
        assert!(gate_pins(&raw, &b).is_empty());
    }

    #[test]
    fn gate_omits_name_with_no_builds_at_all() {
        let raw = pin_map(&[("acl", "2.3.2", 7)]);
        assert!(gate_pins(&raw, &BuiltSet::new()).is_empty());
    }

    #[test]
    fn gate_downgrade_to_unbuilt_version_omits_not_falls_back_higher() {
        // Registry downgraded to 2.3.2 (unbuilt); repo has a HIGHER 2.4.0
        // built. Must omit, not advertise 2.4.0 the registry moved away from.
        let raw = pin_map(&[("acl", "2.3.2", 1)]);
        let b = built(&[("acl", "2.4.0", 3)]);
        assert!(gate_pins(&raw, &b).is_empty());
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
    fn built_nvrs_absent_targets_is_ok_empty() {
        // Absent targets.json (fresh repo) is authoritatively "nothing built",
        // not an error -- so a fresh repo gates to empty and stays in sync.
        let tmp = tempfile::tempdir().unwrap();
        assert!(built_nvrs(tmp.path()).unwrap().is_empty());
    }

    #[test]
    fn built_nvrs_corrupt_targets_errors_not_empty() {
        // A present-but-unreadable targets.json must NOT look like "nothing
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
}
