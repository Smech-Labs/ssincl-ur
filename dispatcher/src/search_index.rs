//! The repo-search index writer, dispatcher-hosted. repo-search owns the
//! schema and indexing logic; this wires it to the daemon's lifecycle. The
//! daemon is the single writer: a startup backfill plus a refresh on every
//! converge pass (which fires on each build completion as well as the timer)
//! reconciles every published stage repo and sweeps every registry's recipe
//! tree.
//!
//! The index is a derived cache, regenerable from the on-disk pkg-meta and
//! recipe substrates. Every failure here is logged and swallowed -- a search
//! hiccup must never disturb a build or the daemon. See
//! `docs/components/repo-search.md`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::Connection;

use crate::config::{RegistryConfig, StageRepoConfig};

pub struct SearchIndex {
    db: Mutex<Connection>,
    /// (repo name, repo root) for each published stage repo.
    repos: Vec<(String, PathBuf)>,
    /// Each registry's recipe tree (`<local_path>/recipes`).
    recipe_roots: Vec<PathBuf>,
}

impl SearchIndex {
    /// Open (creating + migrating if absent) `<state_dir>/search.sqlite` and
    /// capture the substrate roots from config.
    pub fn open(
        state_dir: &Path,
        stage_repos: &[StageRepoConfig],
        registries: &[RegistryConfig],
    ) -> Result<Self, repo_search::Error> {
        let db = repo_search::open_or_init(&state_dir.join("search.sqlite"))?;
        let repos = stage_repos
            .iter()
            .map(|s| (s.name.clone(), s.root.clone()))
            .collect();
        let recipe_roots = registries
            .iter()
            .map(|r| r.local_path.join("recipes"))
            .collect();
        Ok(Self {
            db: Mutex::new(db),
            repos,
            recipe_roots,
        })
    }

    /// Reconcile every published repo and sweep every recipe tree. Blocking,
    /// hash-gated I/O (a no-op pass is cheap); call from `spawn_blocking`.
    pub fn refresh(&self) {
        let db = match self.db.lock() {
            Ok(g) => g,
            Err(e) => {
                eprintln!("search-index: mutex poisoned: {e}");
                return;
            }
        };
        for (repo, root) in &self.repos {
            match repo_search::reconcile(&db, repo, root) {
                Ok(s) if s.indexed + s.pruned > 0 => {
                    eprintln!(
                        "search-index: {repo}: {} indexed, {} pruned",
                        s.indexed, s.pruned
                    )
                }
                Ok(_) => {}
                Err(e) => eprintln!("search-index: reconcile {repo}: {e}"),
            }
        }
        for root in &self.recipe_roots {
            match repo_search::sweep_recipes(&db, root) {
                Ok(s) if s.indexed + s.pruned > 0 => eprintln!(
                    "search-index: recipes {}: {} indexed, {} pruned",
                    root.display(),
                    s.indexed,
                    s.pruned
                ),
                Ok(_) => {}
                Err(e) => eprintln!("search-index: sweep {}: {e}", root.display()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use repo_search::{Kind, Query};

    fn stage_cfg(name: &str, root: PathBuf) -> StageRepoConfig {
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: name.into(),
            root,
            url: None,
            trust_root_path: PathBuf::from("/tmp/trust"),
            retention_days: 30,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false,        buildroot_repo: None,        }
    }

    fn reg_cfg(local_path: PathBuf) -> RegistryConfig {
        RegistryConfig {
            name: "local".into(),
            git_url: "https://example.invalid/r".into(),
            local_path,
            default_mode: autobuilder_api::BuildMode::Release,
            closure: None,
        }
    }

    const SHA: &str = "aa94b0819ec774ecf2d2e05b9760aa5b55e506c97e2a4933aac793204f337721";

    fn write_pkg_meta(stage_root: &Path) {
        let dir = stage_root.join("pkgs/zlib/main/1.3/1/x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("pkg-meta"),
            format!(
                "[package]\nname = \"zlib\"\nsubpkg = \"main\"\nversion = \"1.3\"\n\
                 release = 1\narch = \"x86_64\"\n\n\
                 [payload]\nsha256 = \"{SHA}\"\nsize = 1\nalgorithm = \"tar.zst\"\n\n\
                 [deps.requires]\n\n[deps.provides]\n[deps.provides.soname]\n\
                 \"libz.so.1\" = {{}}\n\n[deps.conflicts]\n\n\
                 [multi-installable]\nenabled = false\n\n\
                 [drops.sysusers]\n\n[drops.tmpfiles]\n\n[drops.preset]\n\n\
                 [license]\nspdx = \"Zlib\"\nfiles = []\n\n\
                 [[files]]\npath = \"/usr/lib64/libz.so.1\"\ntype = \"regular\"\n\
                 mode = \"0755\"\nsha256 = \"{SHA}\"\nsize = 1\n\n\
                 [signature]\nalgorithm = \"ed25519\"\n\
                 public_key = \"d1d5bd4756e54ca8be0238abe8c929af8e7577ca8438b369a474fe9235f761d9\"\n\
                 value = \"60ca1a37865f78b44a696c1b032abd5268024ef71e6bd64c66461c55ad408ecfc4e09c5d7f14a9f7f1a52ca469a1f0b60e533462d80c47426b521280adf9a508\"\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn refresh_indexes_published_and_recipe_substrates() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let stage_root = tmp.path().join("repo/stage0");
        let registry = tmp.path().join("recipes/local");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_pkg_meta(&stage_root);
        std::fs::create_dir_all(registry.join("recipes/zlib")).unwrap();
        std::fs::write(
            registry.join("recipes/zlib/recipe.toml"),
            "[recipe]\nname = \"zlib\"\nversion = \"1.3\"\nrelease = 1\n\n\
             [[source]]\nurl = \"https://zlib.net/zlib-1.3.tar.gz\"\n",
        )
        .unwrap();

        let si = SearchIndex::open(
            &state_dir,
            &[stage_cfg("stage0", stage_root)],
            &[reg_cfg(registry)],
        )
        .unwrap();
        si.refresh();
        // idempotent: a second pass changes nothing.
        si.refresh();

        let db = repo_search::open_read_only(&state_dir.join("search.sqlite")).unwrap();

        let mut q = Query::new("libz.so.1");
        q.kinds = vec![Kind::Provides];
        let hits = repo_search::search(&db, &q).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].package, "zlib");
        assert_eq!(hits[0].repo, "stage0");

        let mut q = Query::new("zlib.net");
        q.kinds = vec![Kind::SourceUrl];
        assert_eq!(repo_search::search(&db, &q).unwrap().len(), 1);
    }

    #[test]
    fn refresh_over_absent_roots_is_harmless() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let si = SearchIndex::open(
            &state_dir,
            &[stage_cfg("stage0", tmp.path().join("nope/repo"))],
            &[reg_cfg(tmp.path().join("nope/registry"))],
        )
        .unwrap();
        si.refresh(); // must not panic over missing substrates
        let db = repo_search::open_read_only(&state_dir.join("search.sqlite")).unwrap();
        let n: i64 = db
            .query_row("SELECT count(*) FROM documents", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }
}
