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
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use tokio::sync::Notify;

use crate::config::SharedTopology;

pub struct SearchIndex {
    db: Mutex<Connection>,
    /// Read at every refresh, so layout API changes are indexed without a restart.
    topology: SharedTopology,
    /// Refresh requests, coalesced. See [`SearchIndex::serve_refreshes`].
    wake: Notify,
}

impl SearchIndex {
    /// Open (creating + migrating if absent) `<state_dir>/search.sqlite`.
    pub fn open(state_dir: &Path, topology: SharedTopology) -> Result<Self, repo_search::Error> {
        let db = repo_search::open_or_init(&state_dir.join("search.sqlite"))?;
        Ok(Self {
            db: Mutex::new(db),
            topology,
            wake: Notify::new(),
        })
    }

    /// (repo name, repo root) per stage repo and each registry's recipe tree,
    /// from the live topology.
    fn substrates(&self) -> (Vec<(String, PathBuf)>, Vec<PathBuf>) {
        let topo = self.topology.read().unwrap_or_else(|e| e.into_inner());
        let repos = topo
            .stage_repos
            .iter()
            .map(|s| (s.name.clone(), s.root.clone()))
            .collect();
        let recipe_roots = topo
            .registries
            .iter()
            .map(|r| r.local_path.join("recipes"))
            .collect();
        (repos, recipe_roots)
    }

    /// Ask for a refresh. Non-blocking and cheap: it wakes
    /// [`serve_refreshes`](Self::serve_refreshes), which does the work.
    ///
    /// Callers must NOT spawn `refresh` themselves. `refresh` holds the
    /// index's `Mutex<Connection>` for the whole pass, so one detached task
    /// per converge pass piles up unbounded blocking threads all contending
    /// for that one lock; a single slow pass and the backlog never drains.
    pub fn request_refresh(&self) {
        self.wake.notify_one();
    }

    /// Run requested refreshes, at most one at a time, until the daemon exits.
    ///
    /// `Notify` holds a single permit, so any number of requests arriving
    /// during a pass coalesce into exactly one follow-up pass. That loses
    /// nothing: a refresh is level-triggered -- it reconciles every substrate
    /// from disk -- so one pass after the last request sees all of it.
    pub async fn serve_refreshes(self: Arc<Self>) {
        loop {
            self.wake.notified().await;
            let me = self.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || me.refresh()).await {
                eprintln!("search-index: refresh task join error: {e}");
            }
        }
    }

    /// Reconcile every published repo and sweep every recipe tree. Blocking,
    /// hash-gated I/O (a no-op pass is cheap); call from `spawn_blocking`.
    pub fn refresh(&self) {
        let (repos, recipe_roots) = self.substrates();
        // The index is a regenerable cache, so a pass that panicked must not disable it for good.
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        for (repo, root) in &repos {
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
        for root in &recipe_roots {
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
    use crate::config::{RegistryConfig, StageRepoConfig, Topology};
    use repo_search::{Kind, Query};

    fn topo(stage_repos: Vec<StageRepoConfig>, registries: Vec<RegistryConfig>) -> SharedTopology {
        Arc::new(std::sync::RwLock::new(Topology { registries, stage_repos }))
    }

    fn stage_cfg(name: &str, root: PathBuf) -> StageRepoConfig {
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: name.into(),
            root,
            url: None,
            trust_root_path: PathBuf::from("/tmp/trust"),
            retention_days: 30,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() }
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

        let si =
            SearchIndex::open(&state_dir, topo(vec![stage_cfg("stage0", stage_root)], vec![reg_cfg(registry)]))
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

    /// The refresh server must keep serving after its first pass. A `Notify`
    /// misuse here (awaiting a `notified()` future built before the wait, or
    /// consuming the permit without looping) shows up as an index that
    /// backfills once at startup and then never updates again -- silent
    /// staleness, not a crash.
    #[tokio::test]
    async fn serve_refreshes_keeps_serving_across_requests() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let registry = tmp.path().join("recipes/local");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_recipe(&registry, "zlib", "1.3");

        let si = Arc::new(
            SearchIndex::open(&state_dir, topo(Vec::new(), vec![reg_cfg(registry.clone())])).unwrap(),
        );
        tokio::spawn(si.clone().serve_refreshes());

        si.request_refresh();
        await_indexed(&state_dir, "zlib", 1).await;

        // A SECOND request, after the first pass has completed, must also be
        // served -- this is the regression the loop exists to prevent.
        write_recipe(&registry, "bzip2", "1.0.8");
        si.request_refresh();
        await_indexed(&state_dir, "bzip2", 1).await;
    }

    /// Requests that arrive while a pass is running are coalesced, never
    /// dropped: the last one must still be reflected in the index.
    #[tokio::test]
    async fn requests_during_a_pass_are_not_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let registry = tmp.path().join("recipes/local");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_recipe(&registry, "zlib", "1.3");

        let si = Arc::new(
            SearchIndex::open(&state_dir, topo(Vec::new(), vec![reg_cfg(registry.clone())])).unwrap(),
        );
        tokio::spawn(si.clone().serve_refreshes());

        // Burst: a pile of requests, with a new recipe landing mid-burst.
        for _ in 0..8 {
            si.request_refresh();
        }
        write_recipe(&registry, "xz", "5.4");
        for _ in 0..8 {
            si.request_refresh();
        }
        await_indexed(&state_dir, "xz", 1).await;
    }

    fn write_recipe(registry: &Path, name: &str, version: &str) {
        let dir = registry.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\n\n\
                 [[source]]\nurl = \"https://{name}.example.com/{name}-{version}.tar.gz\"\n"
            ),
        )
        .unwrap();
    }

    /// Poll the index until `name` has at least `want` source_url hits, or
    /// fail. Polling (not a fixed sleep) so the test is neither flaky nor
    /// slower than the work it waits on.
    async fn await_indexed(state_dir: &Path, name: &str, want: usize) {
        let path = state_dir.join("search.sqlite");
        for _ in 0..200 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let Ok(db) = repo_search::open_read_only(&path) else {
                continue;
            };
            let mut q = Query::new(format!("{name}.example.com"));
            q.kinds = vec![Kind::SourceUrl];
            if repo_search::search(&db, &q).map(|h| h.len()).unwrap_or(0) >= want {
                return;
            }
        }
        panic!("{name} never reached the index");
    }

    #[test]
    fn refresh_over_absent_roots_is_harmless() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let si = SearchIndex::open(
            &state_dir,
            topo(
                vec![stage_cfg("stage0", tmp.path().join("nope/repo"))],
                vec![reg_cfg(tmp.path().join("nope/registry"))],
            ),
        )
        .unwrap();
        si.refresh(); // must not panic over missing substrates
        let db = repo_search::open_read_only(&state_dir.join("search.sqlite")).unwrap();
        let n: i64 = db
            .query_row("SELECT count(*) FROM documents", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_repo_added_to_the_topology_after_open_is_indexed() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let stage_root = tmp.path().join("repo/stage0");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_pkg_meta(&stage_root);
        let topology = topo(Vec::new(), Vec::new());
        let si = SearchIndex::open(&state_dir, topology.clone()).unwrap();
        si.refresh();
        topology.write().unwrap().stage_repos.push(stage_cfg("stage0", stage_root));
        si.refresh();

        let db = repo_search::open_read_only(&state_dir.join("search.sqlite")).unwrap();
        let mut q = Query::new("libz.so.1");
        q.kinds = vec![Kind::Provides];
        let hits = repo_search::search(&db, &q).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].repo, "stage0");
    }

    #[test]
    fn a_poisoned_lock_does_not_disable_the_index() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let registry = tmp.path().join("recipes/local");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_recipe(&registry, "zlib", "1.3");
        let si = Arc::new(SearchIndex::open(&state_dir, topo(Vec::new(), vec![reg_cfg(registry)])).unwrap());
        let poisoner = si.clone();
        let _ = std::thread::spawn(move || {
            let _g = poisoner.db.lock().unwrap();
            panic!("poison the index lock");
        })
        .join();
        assert!(si.db.is_poisoned());
        si.refresh();

        let db = repo_search::open_read_only(&state_dir.join("search.sqlite")).unwrap();
        let mut q = Query::new("zlib.example.com");
        q.kinds = vec![Kind::SourceUrl];
        assert_eq!(repo_search::search(&db, &q).unwrap().len(), 1);
    }
}
