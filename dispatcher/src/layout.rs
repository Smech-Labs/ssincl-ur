//! Runtime layout mutation: persist a hot-swapped [`Topology`] back to the
//! worker-facing config file, and serialize concurrent mutations.
//!
//! The layout API validates a candidate topology, persists it here (so the
//! next spawned worker, which re-reads the config file, sees it), then
//! swaps the in-memory [`crate::config::SharedTopology`]. Once the daemon
//! writes the file it is machine-generated: hand comments do not survive a
//! rewrite -- topology narrative lives in the design docs, not the file.
//! See docs/design/topology-layout-api.md.

use std::path::PathBuf;

use crate::Error;
use crate::config::{Config, Topology};

/// Rewrites the on-disk config with a new topology spliced into the
/// startup `base` (every non-topology field kept verbatim).
pub struct LayoutWriter {
    config_path: PathBuf,
    base: Config,
}

impl LayoutWriter {
    pub fn new(config_path: PathBuf, base: Config) -> Self {
        Self { config_path, base }
    }

    /// Atomically replace the config file with `base` carrying `topology`.
    /// Writes a sibling temp file and renames it over the target, so a
    /// concurrent worker reads either the whole old file or the whole new
    /// one -- never a partial write.
    pub fn persist(&self, topology: &Topology) -> Result<(), Error> {
        let mut cfg = self.base.clone();
        cfg.registries = topology.registries.clone();
        cfg.stage_repos = topology.stage_repos.clone();

        let body = toml::to_string_pretty(&cfg).map_err(|e| Error::ConfigInvalid {
            message: format!("serialize layout: {e}"),
        })?;

        let file_name = self
            .config_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "dispatch.toml".to_string());
        let tmp = self
            .config_path
            .with_file_name(format!(".{file_name}.tmp"));

        std::fs::write(&tmp, body).map_err(|e| Error::State {
            message: format!("write {}: {e}", tmp.display()),
        })?;
        std::fs::rename(&tmp, &self.config_path).map_err(|e| Error::State {
            message: format!("rename onto {}: {e}", self.config_path.display()),
        })?;
        Ok(())
    }
}

/// Shared layout-mutation control in [`crate::api::AppState`]. `lock`
/// serializes the whole read-modify-validate-persist-swap so two
/// concurrent mutations cannot race; `writer` is `None` when no config
/// path is known (in-memory-only, e.g. tests) -- the swap still applies,
/// it just is not persisted for workers.
pub struct LayoutControl {
    pub lock: tokio::sync::Mutex<()>,
    pub writer: Option<LayoutWriter>,
}

impl LayoutControl {
    pub fn new(writer: Option<LayoutWriter>) -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
            writer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RegistryConfig, StageRepoConfig, StageRepoKind};
    use autobuilder_api::BuildMode;
    use std::path::PathBuf;

    fn base_config(dir: &std::path::Path) -> Config {
        Config {
            socket_path: dir.join("api.sock"),
            state_dir: dir.join("state"),
            max_parallel_builds: 1,
            worker_mode: crate::config::WorkerMode::Noop,
            auth_verify_key_hex: "00".repeat(32),
            worker_run_pipeline: false,
            registries: vec![],
            stage_repos: vec![],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: None,
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: Default::default(),
            interrupt_retry_cap: 3,
            converge: Default::default(),
            federation: Default::default(),
            trust_key_dir: None,
        }
    }

    fn topo() -> Topology {
        Topology {
            registries: vec![RegistryConfig {
                name: "base".into(),
                git_url: "file:///r/base".into(),
                local_path: PathBuf::from("/r/base"),
                default_mode: BuildMode::Release,
                closure: None,
            }],
            stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
                name: "Base".into(),
                root: PathBuf::from("/data/repo/Base"),
                url: None,
                trust_root_path: PathBuf::from("/t/Base.root.json"),
                retention_days: 30,
                kind: StageRepoKind::Native,
                signing_key_seed_hex: None,
                realizes: Some("base".into()),
                primary: true,
                // Validation requires a floor of any repo that realizes a
                // registry; only a foundation repo may be floorless.
                buildroot_repo: Some("Buildroot-1.5".into()),
            }],
        }
    }

    #[test]
    fn persist_writes_atomically_and_round_trips_through_load_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dispatch.toml");
        let writer = LayoutWriter::new(path.clone(), base_config(dir.path()));
        let t = topo();

        writer.persist(&t).expect("persist");

        // No temp turd left behind after a clean rename.
        assert!(!dir.path().join(".dispatch.toml.tmp").exists());

        // The generated file must re-load and carry the spliced topology.
        let reloaded = crate::config::load_config(&path).expect("reload generated config");
        assert_eq!(reloaded.registries, t.registries);
        assert_eq!(reloaded.stage_repos, t.stage_repos);
    }

    #[test]
    fn persist_overwrites_a_previous_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dispatch.toml");
        let writer = LayoutWriter::new(path.clone(), base_config(dir.path()));

        writer.persist(&topo()).unwrap();
        let mut t2 = topo();
        t2.stage_repos[0].buildroot_repo = Some("Buildroot-2.1".into());
        writer.persist(&t2).unwrap();

        let reloaded = crate::config::load_config(&path).unwrap();
        assert_eq!(
            reloaded.stage_repos[0].buildroot_repo.as_deref(),
            Some("Buildroot-2.1")
        );
    }
}
