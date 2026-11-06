//! Standalone package-sets reconciler.
//!
//! The sibling of [`crate::pin_reconcile`] for `metadata/sets.json`: per
//! registry, load its `sets/*.toml`, and publish them to the registry's
//! PRIMARY realizing repo as a stage-key-signed TUF target. Level-triggered
//! and idempotent -- [`repo_server::Repo::publish_sets`] is a no-op when the
//! on-disk bytes already match, so a sweep that finds no set change writes
//! nothing.
//!
//! Unlike pins, sets carry NO built-ness gate: a set makes no claim about
//! built artifacts, so the published bytes are a near-verbatim copy of the
//! registry's definitions and membership resolves to N-V-Rs on the client.
//! See docs/design/package-sets.md and docs/design/repo.md "`sets.json`".
//!
//! Only the primary realizing repo is targeted, matching pin_reconcile:
//! non-primary realizations (buildroot legs) and seed/scratch repos are left
//! alone. Filesystem I/O (loads each registry), so callers sweep on an
//! interval, not a tight loop.

use autobuilder_api::StageRepoName;

use crate::Error;
use crate::config::{Config, RegistryConfig};
use crate::publisher::StageRepoPublisher;

/// Outcome of a full [`reconcile_all`] sweep. Robust: a per-registry error is
/// counted and logged, never aborts the remaining registries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetsReconcileStats {
    /// Repos whose `sets.json` was (re)written and the metadata re-rolled.
    pub published: usize,
    /// Repos whose `sets.json` already matched (no roll), or that have no
    /// signer, for which the publisher's write is a no-op.
    pub unchanged: usize,
    /// Registries with no primary repo, or with no sets whose repo also had
    /// no `sets.json` (nothing to do).
    pub skipped: usize,
    /// Registries whose sets failed to load, or whose publish errored (logged).
    pub errored: usize,
}

/// Load a registry's package sets as the publishable [`pkg_set::SetsJson`].
/// Empty when the registry declares no `sets/` dir. Validation (cycles,
/// collisions) happens inside [`autobuilder_deps::load_sets`]; a validation
/// failure surfaces as an error here (and is logged, not fatal to the sweep).
pub(crate) fn registry_sets_json(rc: &RegistryConfig) -> Result<pkg_set::SetsJson, Error> {
    let reg = autobuilder_deps::load(&rc.local_path)?;
    let loaded = autobuilder_deps::load_sets(&reg)?;
    Ok(pkg_set::SetsJson::from_defs(loaded.sets))
}

/// Reconcile every registry's primary repo's `sets.json`. Level-triggered and
/// idempotent: it only writes when a registry's sets changed.
pub fn reconcile_all(cfg: &Config, publisher: &dyn StageRepoPublisher) -> SetsReconcileStats {
    let mut stats = SetsReconcileStats::default();
    for reg in &cfg.registries {
        let Some(sr) = cfg.primary_repo(&reg.name) else {
            stats.skipped += 1;
            continue;
        };
        let sets = match registry_sets_json(reg) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("sets-reconcile: load sets for registry '{}': {e}", reg.name);
                stats.errored += 1;
                continue;
            }
        };
        // A registry with no sets whose repo has no sets.json yet: nothing to
        // do. Don't fabricate an empty sets.json in every registry's repo. If
        // the repo DOES already carry one (the registry dropped all its sets),
        // fall through and publish the empty map so the stale membership clears.
        let has_on_disk = sr.root.join(repo_server::SETS_FILE).exists();
        if sets.sets.is_empty() && !has_on_disk {
            stats.skipped += 1;
            continue;
        }
        let stage_repo = StageRepoName::from(sr.name.as_str());
        match publisher.publish_sets(&stage_repo, &sets) {
            Ok(true) => stats.published += 1,
            Ok(false) => stats.unchanged += 1,
            Err(e) => {
                eprintln!("sets-reconcile: publish '{}': {e}", sr.name);
                stats.errored += 1;
            }
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{StageRepoConfig, StageRepoKind};
    use autobuilder_api::BuildMode;
    use crate::publisher::{PublishItem, PublishOutcome};
    use crate::state::RunRecord;
    use autobuilder_api::RunId;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn write(p: &Path, body: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// Write a registry at `<root>/<name>/` with the given recipes and sets.
    fn write_registry(root: &Path, name: &str, recipes: &[&str], sets: &[(&str, &str)]) -> PathBuf {
        let dir = root.join(name);
        let entries: String = recipes
            .iter()
            .map(|r| format!("\n[[recipe]]\npath = \"recipes/{r}\"\n"))
            .collect();
        write(
            &dir.join("registry.toml"),
            &format!("[registry]\nname = \"{name}\"\nrequire_pins = false\n{entries}"),
        );
        for r in recipes {
            write(
                &dir.join("recipes").join(r).join("recipe.toml"),
                &format!(
                    "[recipe]\nname = \"{r}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://e.invalid/{r}.tgz\"\nsha256 = \"{SHA}\"\nunpack_to = \".\"\n"
                ),
            );
        }
        for (file, body) in sets {
            write(&dir.join("sets").join(file), body);
        }
        dir
    }

    fn reg_cfg(name: &str, local_path: PathBuf) -> RegistryConfig {
        RegistryConfig {
            name: name.into(),
            git_url: "https://example.invalid/r".into(),
            local_path,
            default_mode: BuildMode::Release,
            closure: None,
        }
    }

    fn stage_cfg(name: &str, root: PathBuf, realizes: Option<&str>, primary: bool) -> StageRepoConfig {
        StageRepoConfig {
            name: name.into(),
            root,
            url: None,
            trust_root_path: PathBuf::from("/t.root.json"),
            retention_days: 30,
            kind: StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: realizes.map(Into::into),
            primary,
            buildroot_repo: None,
            watch_upstream: false,
            watch_cve: false,
            watch_bump: false,
            watch_malware: true,
            scratch_floor: false,
            ..Default::default()
        }
    }

    fn config(registries: Vec<RegistryConfig>, stage_repos: Vec<StageRepoConfig>) -> Config {
        Config {
            socket_path: PathBuf::from("/tmp/api.sock"),
            state_dir: PathBuf::from("/tmp/state"),
            cache_dir: PathBuf::from("/tmp/cache"),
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

    /// Records publish_sets calls; other trait methods are unreachable here.
    #[derive(Default)]
    struct FakePublisher {
        sets_calls: Mutex<Vec<(String, pkg_set::SetsJson)>>,
    }

    impl StageRepoPublisher for FakePublisher {
        fn publish_layer(
            &self,
            _stage_repo: &StageRepoName,
            _items: &[PublishItem],
            _run_id: &RunId,
        ) -> Result<PublishOutcome, Error> {
            unreachable!("sets reconcile never publishes a layer")
        }
        fn publish_sets(
            &self,
            stage_repo: &StageRepoName,
            sets: &pkg_set::SetsJson,
        ) -> Result<bool, Error> {
            self.sets_calls
                .lock()
                .unwrap()
                .push((stage_repo.as_str().to_string(), sets.clone()));
            Ok(true)
        }
        fn write_run_record(
            &self,
            _stage_repo: &StageRepoName,
            _record: &RunRecord,
        ) -> Result<(), Error> {
            unreachable!("sets reconcile writes no run record")
        }
    }

    #[test]
    fn registry_sets_json_loads_declared_sets() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_registry(
            tmp.path(),
            "common",
            &["gcc"],
            &[("dev.toml", "[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n")],
        );
        let rc = reg_cfg("common", dir);
        let sj = registry_sets_json(&rc).unwrap();
        assert!(sj.sets.contains_key("dev"));
        assert_eq!(sj.sets["dev"].members, vec!["gcc"]);
    }

    #[test]
    fn registry_sets_json_empty_without_sets_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_registry(tmp.path(), "common", &["gcc"], &[]);
        let rc = reg_cfg("common", dir);
        assert!(registry_sets_json(&rc).unwrap().sets.is_empty());
    }

    #[test]
    fn reconcile_publishes_registry_sets_to_primary_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_registry(
            tmp.path(),
            "common",
            &["gcc"],
            &[("dev.toml", "[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n")],
        );
        let repo_root = tmp.path().join("repo/Common");
        std::fs::create_dir_all(&repo_root).unwrap();
        let cfg = config(
            vec![reg_cfg("common", dir)],
            vec![stage_cfg("Common", repo_root, Some("common"), true)],
        );
        let pubr = FakePublisher::default();
        let stats = reconcile_all(&cfg, &pubr);
        assert_eq!(stats.published, 1);
        assert_eq!(stats.errored, 0);
        let calls = pubr.sets_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "Common");
        assert!(calls[0].1.sets.contains_key("dev"));
    }

    #[test]
    fn reconcile_skips_registry_with_no_sets_and_no_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_registry(tmp.path(), "common", &["gcc"], &[]);
        let repo_root = tmp.path().join("repo/Common");
        std::fs::create_dir_all(&repo_root).unwrap();
        let cfg = config(
            vec![reg_cfg("common", dir)],
            vec![stage_cfg("Common", repo_root, Some("common"), true)],
        );
        let pubr = FakePublisher::default();
        let stats = reconcile_all(&cfg, &pubr);
        assert_eq!(stats.skipped, 1);
        assert_eq!(stats.published, 0);
        assert!(pubr.sets_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn reconcile_ignores_registry_with_no_primary_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = write_registry(
            tmp.path(),
            "common",
            &["gcc"],
            &[("dev.toml", "[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n")],
        );
        // Repo realizes the registry but is NOT primary -> no primary_repo.
        let repo_root = tmp.path().join("repo/Common");
        std::fs::create_dir_all(&repo_root).unwrap();
        let cfg = config(
            vec![reg_cfg("common", dir)],
            vec![stage_cfg("Common", repo_root, Some("common"), false)],
        );
        let pubr = FakePublisher::default();
        let stats = reconcile_all(&cfg, &pubr);
        assert_eq!(stats, SetsReconcileStats { skipped: 1, ..Default::default() });
        assert!(pubr.sets_calls.lock().unwrap().is_empty());
    }

    struct FixedPublisher(fn() -> Result<bool, Error>);

    impl StageRepoPublisher for FixedPublisher {
        fn publish_layer(
            &self,
            _stage_repo: &StageRepoName,
            _items: &[PublishItem],
            _run_id: &RunId,
        ) -> Result<PublishOutcome, Error> {
            unreachable!("sets reconcile never publishes a layer")
        }
        fn publish_sets(&self, _: &StageRepoName, _: &pkg_set::SetsJson) -> Result<bool, Error> {
            (self.0)()
        }
        fn write_run_record(&self, _: &StageRepoName, _: &RunRecord) -> Result<(), Error> {
            unreachable!("sets reconcile writes no run record")
        }
    }

    fn one_set_config(tmp: &Path, set_body: &str) -> Config {
        let dir = write_registry(tmp, "common", &["gcc"], &[("dev.toml", set_body)]);
        let repo_root = tmp.join("repo/Common");
        std::fs::create_dir_all(&repo_root).unwrap();
        config(
            vec![reg_cfg("common", dir)],
            vec![stage_cfg("Common", repo_root, Some("common"), true)],
        )
    }

    const DEV_SET: &str = "[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n";

    #[test]
    fn reconcile_counts_a_failed_publish_as_errored_and_a_noop_as_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = one_set_config(tmp.path(), DEV_SET);
        let failing = FixedPublisher(|| {
            Err(Error::Publish {
                message: "disk full".into(),
            })
        });
        assert_eq!(reconcile_all(&cfg, &failing), SetsReconcileStats { errored: 1, ..Default::default() });
        let noop = FixedPublisher(|| Ok(false));
        assert_eq!(reconcile_all(&cfg, &noop), SetsReconcileStats { unchanged: 1, ..Default::default() });
    }

    #[test]
    fn reconcile_counts_an_unloadable_sets_file_as_errored_without_publishing() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = one_set_config(tmp.path(), "[set\n");
        let pubr = FakePublisher::default();
        assert_eq!(reconcile_all(&cfg, &pubr), SetsReconcileStats { errored: 1, ..Default::default() });
        assert!(pubr.sets_calls.lock().unwrap().is_empty());
    }
}
