//! The topology `dispatch init` seeds on a packaged node.
//!
//! A node builds its own recipes into a native `Dev` repo and floors on the
//! repos the host OS was installed from, federated on demand. Those repos,
//! their URLs and their pinned roots are already in `/etc/pkg/repos.d`, which
//! got onto the disk by the same path as the OS itself -- so that is the
//! anchor to inherit, not a URL compiled into this binary. See
//! docs/design/deployment-layout.md, "Bringing one up".

use std::path::{Path, PathBuf};

use autobuilder_api::BuildMode;
use serde::Deserialize;

use crate::config::{PayloadSync, RegistryConfig, StageRepoConfig, Topology};
use crate::error::Error;

/// The native repo a fresh node signs and publishes into.
pub const DEV_REPO: &str = "Dev";
/// The registry `Dev` realizes.
pub const DEV_REGISTRY: &str = "dev";

/// One `pkg` client repo drop-in, reduced to what federation needs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PkgRepo {
    pub name: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub tuf_root: Option<PathBuf>,
    #[serde(default)]
    pub priority: i64,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    #[serde(default)]
    pub consumes: Vec<String>,
    #[serde(default)]
    pub stream: Option<String>,
}

fn enabled_default() -> bool {
    true
}

/// Every `*.toml` drop-in under `dir`, in name order. An absent directory is
/// no repos. Unknown keys are ignored: this reads the client's file, and the
/// client's schema is not ours to police.
pub fn read_pkg_repos(dir: &Path) -> Result<Vec<PkgRepo>, Error> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::ConfigInvalid {
                message: format!("read {}: {e}", dir.display()),
            });
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).map_err(|e| Error::ConfigInvalid {
                message: format!("read {}: {e}", p.display()),
            })?;
            toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
                message: format!("{}: {e}", p.display()),
            })
        })
        .collect()
}

/// The repos that can be federated: enabled, with a URL and a pinned root.
fn federable(repos: &[PkgRepo]) -> Vec<&PkgRepo> {
    repos
        .iter()
        .filter(|r| r.enabled && r.url.is_some() && r.tuf_root.is_some() && r.name != DEV_REPO)
        .collect()
}

/// The first-run topology for `layout`, federating `repos`. `None` when no
/// repo is federable -- there is nothing to floor `Dev` on, and a `Dev` with
/// no floor does not validate.
pub fn default_topology(layout: &deploy_env::Layout, repos: &[PkgRepo]) -> Option<Topology> {
    let fed = federable(repos);
    let names: Vec<&str> = fed.iter().map(|r| r.name.as_str()).collect();
    // The floor Dev builds on: the repo nothing else here consumes. Two such
    // tops means two unrelated chains; the client's own priority breaks it.
    let top = fed
        .iter()
        .filter(|r| !fed.iter().any(|o| o.consumes.iter().any(|c| c == &r.name)))
        .max_by(|a, b| a.priority.cmp(&b.priority).then(b.name.cmp(&a.name)))?;

    let mut stage_repos: Vec<StageRepoConfig> = fed
        .iter()
        .map(|r| {
            let root = match &r.stream {
                Some(s) => layout.repos().join(s).join(&r.name),
                None => layout.repos().join(&r.name),
            };
            let mut url = r.url.clone().unwrap_or_default();
            if !url.ends_with('/') {
                url.push('/');
            }
            StageRepoConfig {
                name: r.name.clone(),
                root,
                url: Some(url),
                payloads: PayloadSync::OnDemand,
                trust_root_path: trust_dir(layout).join(format!("{}.root.json", r.name)),
                buildroot_repo: r
                    .consumes
                    .iter()
                    .find(|c| names.contains(&c.as_str()))
                    .cloned(),
                stream: r.stream.clone(),
                scratch_floor: r.name == top.name,
                watch_upstream: false,
                watch_cve: false,
                watch_bump: false,
                ..Default::default()
            }
        })
        .collect();

    let dev_root = layout.repos().join(DEV_REPO);
    stage_repos.insert(
        0,
        StageRepoConfig {
            name: DEV_REPO.into(),
            // The publisher writes this self-signed root on first publish.
            trust_root_path: dev_root.join("metadata/1.root.json"),
            root: dev_root,
            realizes: Some(DEV_REGISTRY.into()),
            primary: true,
            buildroot_repo: Some(top.name.clone()),
            ..Default::default()
        },
    );

    let registry_path = registry_dir(layout);
    Some(Topology {
        registries: vec![RegistryConfig {
            name: DEV_REGISTRY.into(),
            git_url: format!("file://{}", registry_path.display()),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos,
    })
}

/// Where federated trust roots are pinned: `/var/lib/dispatcher/trust`.
pub fn trust_dir(layout: &deploy_env::Layout) -> PathBuf {
    layout.statedir().join("trust")
}

/// The `dev` registry's checkout: `/var/lib/dispatcher/recipes/dev`.
pub fn registry_dir(layout: &deploy_env::Layout) -> PathBuf {
    layout.recipes().join(DEV_REGISTRY)
}

/// The pinned root to copy for federated `repo`: the client drop-in of the
/// same name, else one whose URL matches. Root paths in a drop-in are
/// absolute on the host, so they are re-rooted under a test prefix.
pub fn pkg_root_for(
    layout: &deploy_env::Layout,
    repos: &[PkgRepo],
    repo: &StageRepoConfig,
) -> Option<PathBuf> {
    let trim = |u: &str| u.trim_end_matches('/').to_string();
    let want = repo.url.as_deref().map(trim);
    let hit = repos.iter().filter(|r| r.tuf_root.is_some()).find(|r| r.name == repo.name).or_else(|| {
        repos
            .iter()
            .filter(|r| r.tuf_root.is_some())
            .find(|r| want.is_some() && r.url.as_deref().map(trim) == want)
    })?;
    let path = hit.tuf_root.as_ref()?;
    Some(match layout.prefix() {
        Some(p) => p.join(path.strip_prefix("/").unwrap_or(path)),
        None => path.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(name: &str, prio: i64, consumes: &[&str]) -> PkgRepo {
        PkgRepo {
            name: name.into(),
            url: Some(format!("https://example.test/repo/S/{name}")),
            tuf_root: Some(PathBuf::from(format!("/etc/pkg/{}.root.json", name.to_lowercase()))),
            priority: prio,
            enabled: true,
            consumes: consumes.iter().map(|s| s.to_string()).collect(),
            stream: None,
        }
    }

    fn sandcastle() -> Vec<PkgRepo> {
        vec![repo("S-Base", 10, &[]), repo("S-Common", 20, &["S-Base"])]
    }

    fn find<'a>(t: &'a Topology, name: &str) -> &'a StageRepoConfig {
        t.stage_repos.iter().find(|s| s.name == name).unwrap()
    }

    #[test]
    fn dev_floors_on_the_top_of_the_client_chain() {
        let layout = deploy_env::Layout::under("/r");
        let t = default_topology(&layout, &sandcastle()).unwrap();
        t.validate().unwrap();
        let dev = find(&t, DEV_REPO);
        assert!(dev.primary && dev.url.is_none());
        assert_eq!(dev.realizes.as_deref(), Some(DEV_REGISTRY));
        assert_eq!(dev.buildroot_repo.as_deref(), Some("S-Common"));
        assert_eq!(find(&t, "S-Common").buildroot_repo.as_deref(), Some("S-Base"));
        assert_eq!(find(&t, "S-Base").buildroot_repo, None);
    }

    #[test]
    fn federated_repos_cache_on_demand_and_the_top_is_the_scratch_floor() {
        let layout = deploy_env::Layout::under("/r");
        let t = default_topology(&layout, &sandcastle()).unwrap();
        for name in ["S-Base", "S-Common"] {
            let s = find(&t, name);
            assert_eq!(s.payloads, PayloadSync::OnDemand, "{name}");
            assert!(s.url.as_deref().unwrap().ends_with('/'), "{name}");
        }
        let scratch: Vec<&str> =
            t.stage_repos.iter().filter(|s| s.scratch_floor).map(|s| s.name.as_str()).collect();
        assert_eq!(scratch, ["S-Common"]);
    }

    #[test]
    fn no_federable_repo_means_no_topology() {
        let layout = deploy_env::Layout::under("/r");
        let mut off = sandcastle();
        for r in &mut off {
            r.enabled = false;
        }
        assert!(default_topology(&layout, &off).is_none());
        let mut rootless = sandcastle();
        for r in &mut rootless {
            r.tuf_root = None;
        }
        assert!(default_topology(&layout, &rootless).is_none());
        assert!(default_topology(&layout, &[]).is_none());
    }

    #[test]
    fn a_consume_edge_outside_the_set_is_dropped() {
        let layout = deploy_env::Layout::under("/r");
        let mut repos = sandcastle();
        repos[0].enabled = false;
        let t = default_topology(&layout, &repos).unwrap();
        t.validate().unwrap();
        assert_eq!(find(&t, "S-Common").buildroot_repo, None);
    }

    #[test]
    fn a_stream_nests_the_view_under_it() {
        let layout = deploy_env::Layout::under("/r");
        let mut repos = sandcastle();
        for r in &mut repos {
            r.stream = Some("S".into());
        }
        let t = default_topology(&layout, &repos).unwrap();
        assert_eq!(find(&t, "S-Base").root, PathBuf::from("/r/var/lib/dispatcher/repos/S/S-Base"));
        assert_eq!(find(&t, DEV_REPO).root, PathBuf::from("/r/var/lib/dispatcher/repos/Dev"));
    }

    #[test]
    fn roots_match_by_name_then_by_url_and_are_rerooted() {
        let layout = deploy_env::Layout::under("/r");
        let repos = sandcastle();
        let t = default_topology(&layout, &repos).unwrap();
        assert_eq!(
            pkg_root_for(&layout, &repos, find(&t, "S-Base")),
            Some(PathBuf::from("/r/etc/pkg/s-base.root.json"))
        );
        let renamed = StageRepoConfig {
            name: "Base".into(),
            url: Some("https://example.test/repo/S/S-Base/".into()),
            ..Default::default()
        };
        assert_eq!(
            pkg_root_for(&layout, &repos, &renamed),
            Some(PathBuf::from("/r/etc/pkg/s-base.root.json"))
        );
    }

    #[test]
    fn drop_ins_parse_with_unknown_keys_and_in_name_order() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("b.toml"),
            "name = \"B\"\nurl = \"https://x/B\"\ntuf_root = \"/etc/pkg/b.root.json\"\nfuture = 1\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("a.toml"), "name = \"A\"\nenabled = false\n").unwrap();
        std::fs::write(tmp.path().join("notes.txt"), "ignored").unwrap();
        let repos = read_pkg_repos(tmp.path()).unwrap();
        assert_eq!(repos.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["A", "B"]);
        assert!(!repos[0].enabled && repos[1].enabled);
        assert!(read_pkg_repos(&tmp.path().join("absent")).unwrap().is_empty());
    }
}
