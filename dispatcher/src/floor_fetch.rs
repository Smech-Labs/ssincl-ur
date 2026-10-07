//! Payloads for a federated repo synced with `payloads = "on-demand"`.
//!
//! Such a view carries every build-relevant `pkg-meta` and only the payloads
//! some build has already needed. Before a sysroot pass installs a set of
//! packages, the worker hands that set here: each payload the view lacks is
//! fetched into the shared `upstream/` cache, verified against the sha256 its
//! signed manifest names, and hardlinked into the view, so pkg-sysroot reads
//! the view as the local repo it always has. The cache is what spares the
//! next build the fetch. See docs/design/deployment-layout.md.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::config::{PayloadSync, StageRepoConfig};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fetched {
    pub blobs: usize,
    pub bytes: u64,
    /// The repos anything was fetched from, in chain order.
    pub repos: Vec<String>,
}

/// Where a fetch stands: reported once before a repo's first download
/// (`done == 0`) and after every blob, so a cold floor that downloads for
/// minutes is visibly working rather than hung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress<'a> {
    pub repo: &'a str,
    pub done: usize,
    pub total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Make every payload `install` names, in every on-demand repo of `chain`,
/// present in that repo's view. Mirrors and local repos are left alone.
pub fn ensure_payloads(
    stage_repos: &[StageRepoConfig],
    upstream_cache: &Path,
    chain: &[&Path],
    install: &[String],
    on_progress: &mut dyn FnMut(&Progress<'_>),
) -> Result<Fetched, Error> {
    let mut fetched = Fetched::default();
    for root in chain {
        let Some(repo) = stage_repos
            .iter()
            .find(|s| s.root.as_path() == *root && s.payloads == PayloadSync::OnDemand)
        else {
            continue;
        };
        let Some(url) = repo.url.as_deref() else {
            continue;
        };
        let mut missing = Vec::new();
        for named in payloads_named(root, install)? {
            let view_blob = repo_layout::data_path(root, &named.sha).map_err(|e| {
                fail(repo, &named.spec, format!("invalid payload sha256 {}: {e}", named.sha))
            })?;
            if view_blob.exists() {
                continue;
            }
            let cache_blob = autobuilder_core::cache_path(upstream_cache, &named.sha)
                .map_err(|e| fail(repo, &named.spec, format!("cache path for {}: {e}", named.sha)))?;
            if cache_blob.exists() {
                crate::base_sync::link_into_view(&cache_blob, &view_blob, &repo.name)?;
            } else {
                missing.push((named, cache_blob, view_blob));
            }
        }
        if missing.is_empty() {
            continue;
        }
        let mut progress = Progress {
            repo: &repo.name,
            done: 0,
            total: missing.len(),
            bytes_done: 0,
            bytes_total: missing.iter().map(|(n, _, _)| n.size).sum(),
        };
        on_progress(&progress);
        let store = pkg_fetch_blob::HttpStore::new(url)
            .map_err(|e| fail(repo, &missing[0].0.spec, format!("blob store for {url}: {e}")))?
            .with_max_bytes(crate::base_sync::BASE_SYNC_MAX_BLOB_BYTES);
        for (named, cache_blob, view_blob) in &missing {
            let (sha, spec) = (&named.sha, &named.spec);
            if let Some(parent) = cache_blob.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| fail(repo, spec, format!("create {}: {e}", parent.display())))?;
            }
            let n = pkg_fetch_blob::fetch_to(&store, sha, cache_blob)
                .map_err(|e| fail(repo, spec, format!("fetch payload {sha} from {url}: {e}")))?;
            crate::base_sync::link_into_view(cache_blob, view_blob, &repo.name)?;
            fetched.blobs += 1;
            fetched.bytes += n;
            progress.done += 1;
            progress.bytes_done += n;
            on_progress(&progress);
        }
        fetched.repos.push(repo.name.clone());
    }
    Ok(fetched)
}

struct Named {
    sha: String,
    size: u64,
    spec: String,
}

/// The payload of every manifest in `root` an install spec names, with the
/// spec that named it. A spec is `name/subpkg`, or a bare `name`
/// for all its subpackages. Every version the view carries counts: a synced
/// view carries the upstream's current one, and taking one more than
/// pkg-sysroot picks is the safe side to be wrong on.
fn payloads_named(root: &Path, install: &[String]) -> Result<Vec<Named>, Error> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for spec in install {
        let Some(dir) = spec_dir(root, spec) else {
            continue;
        };
        if !dir.is_dir() {
            continue;
        }
        for path in repo_layout::pkg_meta_paths(&dir) {
            let path = path.map_err(|e| Error::Publish {
                message: format!("walk {}: {e}", dir.display()),
            })?;
            let bytes = std::fs::read(&path).map_err(|e| Error::Publish {
                message: format!("read {}: {e}", path.display()),
            })?;
            let manifest = pkg_format::parse(&bytes).map_err(|e| Error::Publish {
                message: format!("parse {}: {e}", path.display()),
            })?;
            if seen.insert(manifest.payload.sha256.clone()) {
                out.push(Named {
                    sha: manifest.payload.sha256,
                    size: manifest.payload.size,
                    spec: spec.clone(),
                });
            }
        }
    }
    Ok(out)
}

/// Where a spec's manifests live under `root/pkgs`, or `None` for a spec
/// that is not a plain relative name.
fn spec_dir(root: &Path, spec: &str) -> Option<PathBuf> {
    let segments: Vec<&str> = spec.split('/').collect();
    if segments.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return None;
    }
    Some(segments.iter().fold(root.join("pkgs"), |dir, s| dir.join(s)))
}

fn fail(repo: &StageRepoConfig, spec: &str, detail: String) -> Error {
    Error::Publish {
        message: format!(
            "on-demand payload for {spec} from federated repo {}: {detail}",
            repo.name
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const UNREACHABLE: &str = "http://127.0.0.1:1";

    fn manifest(name: &str, subpkg: &str, payload: &[u8]) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: hex::encode(Sha256::digest(payload)),
                size: payload.len() as u64,
            },
            deps: Default::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn seed(root: &Path, m: &pkg_format::Manifest) {
        let meta = repo_layout::pkgs_path(
            root,
            &m.package.name,
            &m.package.subpkg,
            &m.package.version,
            m.package.release as u64,
            &m.package.arch,
        ).unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, pkg_format::write(m)).unwrap();
    }

    fn federated(root: &Path, url: &str, payloads: PayloadSync) -> StageRepoConfig {
        StageRepoConfig {
            name: "Common".into(),
            root: root.to_path_buf(),
            url: Some(url.into()),
            payloads,
            ..Default::default()
        }
    }

    /// Answers every request with `body`, counting them.
    fn serve(body: &[u8]) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        let body = body.to_vec();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(&body);
            }
        });
        (url, hits)
    }

    fn blob_in(root: &Path, m: &pkg_format::Manifest) -> PathBuf {
        repo_layout::data_path(root, &m.payload.sha256).unwrap()
    }

    #[test]
    fn a_missing_payload_is_fetched_once_cached_and_linked_into_the_view() {
        let tmp = tempfile::tempdir().unwrap();
        let (view, cache) = (tmp.path().join("view"), tmp.path().join("cache"));
        let m = manifest("foo", "bin", b"payload bytes");
        seed(&view, &m);
        let (url, hits) = serve(b"payload bytes");
        let repos = [federated(&view, &url, PayloadSync::OnDemand)];

        let got = ensure_payloads(&repos, &cache, &[&view], &["foo/bin".into()], &mut |_| {}).unwrap();
        assert_eq!(
            got,
            Fetched { blobs: 1, bytes: 13, repos: vec!["Common".into()] }
        );
        let view_blob = blob_in(&view, &m);
        assert_eq!(std::fs::read(&view_blob).unwrap(), b"payload bytes");
        assert_eq!(std::fs::metadata(&view_blob).unwrap().nlink(), 2, "linked from the cache");

        let again = ensure_payloads(&repos, &cache, &[&view], &["foo/bin".into()], &mut |_| {}).unwrap();
        assert_eq!(again, Fetched::default());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the second build fetches nothing");
    }

    #[test]
    fn progress_is_reported_before_the_first_blob_and_after_each() {
        let tmp = tempfile::tempdir().unwrap();
        let (view, cache) = (tmp.path().join("view"), tmp.path().join("cache"));
        let m = manifest("foo", "bin", b"payload bytes");
        seed(&view, &m);
        let (url, _) = serve(b"payload bytes");
        let repos = [federated(&view, &url, PayloadSync::OnDemand)];

        let mut seen = Vec::new();
        ensure_payloads(&repos, &cache, &[&view], &["foo/bin".into()], &mut |p| {
            seen.push((p.repo.to_string(), p.done, p.total, p.bytes_done, p.bytes_total))
        })
        .unwrap();
        assert_eq!(
            seen,
            [("Common".into(), 0, 1, 0, 13), ("Common".into(), 1, 1, 13, 13)]
        );

        let mut again = 0;
        ensure_payloads(&repos, &cache, &[&view], &["foo/bin".into()], &mut |_| again += 1)
            .unwrap();
        assert_eq!(again, 0, "nothing to fetch reports nothing");
    }

    #[test]
    fn a_payload_the_peer_serves_wrong_is_refused_and_lands_nowhere() {
        let tmp = tempfile::tempdir().unwrap();
        let (view, cache) = (tmp.path().join("view"), tmp.path().join("cache"));
        let m = manifest("foo", "bin", b"payload bytes");
        seed(&view, &m);
        let (url, _) = serve(b"something else");
        let repos = [federated(&view, &url, PayloadSync::OnDemand)];

        let err = ensure_payloads(&repos, &cache, &[&view], &["foo/bin".into()], &mut |_| {}).unwrap_err();
        assert!(err.to_string().contains("foo/bin"), "{err}");
        assert!(!blob_in(&view, &m).exists());
        assert!(!autobuilder_core::cache_path(&cache, &m.payload.sha256).unwrap().exists());
    }

    #[test]
    fn a_payload_already_cached_is_linked_without_the_network() {
        let tmp = tempfile::tempdir().unwrap();
        let (view, cache) = (tmp.path().join("view"), tmp.path().join("cache"));
        let m = manifest("foo", "bin", b"payload bytes");
        seed(&view, &m);
        let cached = autobuilder_core::cache_path(&cache, &m.payload.sha256).unwrap();
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, b"payload bytes").unwrap();
        let repos = [federated(&view, UNREACHABLE, PayloadSync::OnDemand)];

        let got = ensure_payloads(&repos, &cache, &[&view], &["foo/bin".into()], &mut |_| {}).unwrap();
        assert_eq!(got, Fetched::default());
        assert!(blob_in(&view, &m).exists());
    }

    #[test]
    fn a_mirror_and_a_local_repo_are_never_fetched_for() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let (mirror, local) = (tmp.path().join("mirror"), tmp.path().join("local"));
        let m = manifest("foo", "bin", b"payload bytes");
        seed(&mirror, &m);
        seed(&local, &m);
        let repos = [
            federated(&mirror, UNREACHABLE, PayloadSync::Mirror),
            StageRepoConfig { name: "Dev".into(), root: local.clone(), ..Default::default() },
        ];

        let got =
            ensure_payloads(&repos, &cache, &[&local, &mirror], &["foo/bin".into()], &mut |_| {}).unwrap();
        assert_eq!(got, Fetched::default());
        assert!(!blob_in(&mirror, &m).exists());
    }

    #[test]
    fn only_the_subpackages_a_pass_installs_are_fetched() {
        let tmp = tempfile::tempdir().unwrap();
        let (view, cache) = (tmp.path().join("view"), tmp.path().join("cache"));
        let bin = manifest("foo", "bin", b"the bin payload");
        let dev = manifest("foo", "dev", b"the dev payload");
        seed(&view, &bin);
        seed(&view, &dev);
        // Serves only bin's bytes: a fetch of dev would fail verification.
        let (url, hits) = serve(b"the bin payload");
        let repos = [federated(&view, &url, PayloadSync::OnDemand)];

        let got = ensure_payloads(
            &repos,
            &cache,
            &[&view],
            &["foo/bin".into(), "bar/lib".into(), "../../etc".into()],
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(got.blobs, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(blob_in(&view, &bin).exists());
        assert!(!blob_in(&view, &dev).exists());
    }

    #[test]
    fn a_bare_name_takes_every_subpackage_it_has() {
        let tmp = tempfile::tempdir().unwrap();
        let view = tmp.path().join("view");
        seed(&view, &manifest("foo", "bin", b"b"));
        seed(&view, &manifest("foo", "lib", b"l"));
        assert_eq!(payloads_named(&view, &["foo".into()]).unwrap().len(), 2);
    }

    #[test]
    fn payloads_default_to_a_mirror_and_say_so_only_when_on_demand() {
        let base = "name = \"Common\"\nroot = \"/r\"\nurl = \"http://peer/Common/\"\ntrust_root_path = \"/t\"\n";
        let mirror: StageRepoConfig = toml::from_str(base).unwrap();
        assert_eq!(mirror.payloads, PayloadSync::Mirror);
        assert!(!toml::to_string(&mirror).unwrap().contains("payloads"));

        let lazy: StageRepoConfig =
            toml::from_str(&format!("{base}payloads = \"on-demand\"\n")).unwrap();
        assert_eq!(lazy.payloads, PayloadSync::OnDemand);
        assert!(toml::to_string(&lazy).unwrap().contains("payloads = \"on-demand\""));
    }
}
