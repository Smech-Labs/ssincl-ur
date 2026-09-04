//! Runtime layout mutation: persist a hot-swapped [`Topology`] to
//! `/var/lib/dispatcher/topology.toml`, and serialize concurrent mutations.
//!
//! The layout API validates a candidate topology, persists it here (so the
//! next spawned worker, which re-reads it, sees the change), then swaps the
//! in-memory [`crate::config::SharedTopology`]. The file is
//! machine-generated: hand comments do not survive a rewrite -- topology
//! narrative lives in the design docs, not the file.
//!
//! Only the topology is written. `/etc/dispatcher/dispatch.toml` is
//! operator-owned and read-only to the daemon, and trust material never
//! reaches a TOML at all (`config::strip_trust_keys`). See
//! docs/design/topology-layout-api.md and docs/design/deployment-layout.md.

use std::path::PathBuf;

use crate::Error;
use crate::config::Topology;

/// Rewrites the machine-owned topology file.
pub struct LayoutWriter {
    topology_path: PathBuf,
}

impl LayoutWriter {
    pub fn new(topology_path: PathBuf) -> Self {
        Self { topology_path }
    }

    /// Atomically replace the topology file. Writes a sibling temp file and
    /// renames it over the target, so a concurrent worker reads either the
    /// whole old file or the whole new one -- never a partial write.
    pub fn persist(&self, topology: &Topology) -> Result<(), Error> {
        let body = toml::to_string_pretty(topology).map_err(|e| Error::ConfigInvalid {
            message: format!("serialize topology: {e}"),
        })?;

        let file_name = self
            .topology_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "topology.toml".to_string());
        let tmp = self
            .topology_path
            .with_file_name(format!(".{file_name}.tmp"));

        std::fs::write(&tmp, body).map_err(|e| Error::State {
            message: format!("write {}: {e}", tmp.display()),
        })?;
        std::fs::rename(&tmp, &self.topology_path).map_err(|e| Error::State {
            message: format!("rename onto {}: {e}", self.topology_path.display()),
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
                ..Default::default()
            }],
        }
    }

    #[test]
    fn persist_writes_atomically_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("topology.toml");
        let writer = LayoutWriter::new(path.clone());
        let t = topo();

        writer.persist(&t).expect("persist");

        // No temp turd left behind after a clean rename.
        assert!(!dir.path().join(".topology.toml.tmp").exists());

        let reloaded = crate::config::load_topology(&path).expect("reload topology");
        assert_eq!(reloaded, t);
    }

    #[test]
    fn persist_overwrites_a_previous_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("topology.toml");
        let writer = LayoutWriter::new(path.clone());

        writer.persist(&topo()).unwrap();
        let mut t2 = topo();
        t2.stage_repos[0].buildroot_repo = Some("Buildroot-2.1".into());
        writer.persist(&t2).unwrap();

        let reloaded = crate::config::load_topology(&path).unwrap();
        assert_eq!(
            reloaded.stage_repos[0].buildroot_repo.as_deref(),
            Some("Buildroot-2.1")
        );
    }

    #[test]
    fn persist_never_touches_the_operator_config() {
        // /etc is read-only to the dispatch user; only the topology moves.
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("dispatch.toml");
        std::fs::write(&etc, "worker_mode = \"noop\"\n").unwrap();
        let before = std::fs::read(&etc).unwrap();

        LayoutWriter::new(dir.path().join("topology.toml"))
            .persist(&topo())
            .unwrap();

        assert_eq!(std::fs::read(&etc).unwrap(), before);
    }

    #[test]
    fn a_stripped_topology_persists_no_key_material() {
        // The write path (api.rs) calls strip_trust_keys before persisting,
        // so the gated keys dir stays the only place a seed lives and
        // revoking one is a single `rm`. This pins the pair.
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let path = dir.path().join("topology.toml");

        let mut t = topo();
        t.stage_repos[0].signing_key_seed_hex = Some("ab".repeat(32));
        crate::config::strip_trust_keys(&mut t.stage_repos, Some(keys.as_path()));
        LayoutWriter::new(path.clone()).persist(&t).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("signing_key_seed_hex"), "topology.toml = {text}");
        assert!(!text.contains(&"ab".repeat(32)), "topology.toml = {text}");
    }
}
