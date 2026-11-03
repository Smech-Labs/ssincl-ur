//! `pkg list` answers about local state, so an unreachable repo must not stop
//! it answering.
//!
//! It used to. The repo column comes from each repo's pin file, and fetching
//! that failed the whole command -- so a question about `/var/lib/pkg` died on
//! a network error, and a configured-but-down repo was treated worse than a
//! repo that was never configured at all (which has always listed fine, with
//! the column reading `-`).
//!
//! Real transport, real signed metadata: repo_server publishes a signed
//! canonical repo, the loopback harness serves it, the cache warms, and every later run
//! reads the cache alone, the server stopped or not.

mod support;
use support::StaticServer;

use std::path::{Path, PathBuf};
use std::process::Command;

use pkg_format::Manifest;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use support::{fixture_manifest, pkg_bin};

fn publish_item(manifest: &Manifest, tmp: &Path, payload: &[u8]) -> PublishItem {
    let manifest_bytes = pkg_format::canonical_bytes(manifest);
    let payload_path = tmp.join("payload.pkg-data");
    std::fs::write(&payload_path, payload).unwrap();
    PublishItem {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release as u64,
        arch: manifest.package.arch.clone(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes,
        payload_path,
    }
}

/// A signed repo carrying one pinned package, plus an installed state holding
/// the same one. Returns (base_url, tuf_root, state_root, server, guard).
fn served_repo() -> (String, PathBuf, PathBuf, StaticServer, tempfile::TempDir) {
    served_repo_with(false)
}

/// [`served_repo`], optionally publishing `+sys` = [zlib] and recording it as
/// an installed set root.
fn served_repo_with(sys_set: bool) -> (String, PathBuf, PathBuf, StaticServer, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();

    let payload = b"payload";
    let mut m = fixture_manifest("zlib", "1.3.1");
    m.package.subpkg = "lib".into();
    m.package.release = 2;
    // publish_layer verifies the payload against the manifest's claim, so the
    // fixture's placeholder digest has to be replaced with the real one.
    m.payload.sha256 = support::sha256_hex(payload);
    m.payload.size = payload.len() as u64;

    let (_, priv_key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(priv_key).expect("tuf signer");
    let item = publish_item(&m, tmp.path(), payload);
    let repo = Repo::open(&repo_root).unwrap();
    repo.publish_layer(std::slice::from_ref(&item), None, Some(&signer)).unwrap();
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        item.name.clone(),
        Nvr { version: item.version.clone(), release: item.release },
    );
    repo.publish_layer(&[], Some(&PinSet { current, ..Default::default() }), Some(&signer)).unwrap();
    if sys_set {
        let mut sets = pkg_set::SetsJson::default();
        sets.sets.insert(
            "sys".into(),
            pkg_set::SetEntry { description: None, members: vec!["zlib".into()] },
        );
        repo.publish_sets(&sets, &signer).unwrap();
    }

    let mut state = pkg_state::open(&state_root).unwrap();
    {
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m).unwrap();
        tx.commit().unwrap();
    }
    drop(state);
    if sys_set {
        support::record_roots(&state_root, &[], &["sys"]);
    }

    let tuf_root = repo_root.join("metadata/1.root.json");
    assert!(tuf_root.exists(), "publish should have written 1.root.json");
    let server = StaticServer::new(repo_root);
    (server.base_url.clone(), tuf_root, state_root, server, tmp)
}

fn list(base_url: &str, tuf_root: &Path, state_root: &Path, cache: &Path) -> std::process::Output {
    run(base_url, tuf_root, state_root, cache, "list")
}

fn run(
    base_url: &str,
    tuf_root: &Path,
    state_root: &Path,
    cache: &Path,
    cmd: &str,
) -> std::process::Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo-url",
            base_url,
            "--tuf-root",
            tuf_root.to_str().unwrap(),
            "--state-root",
            state_root.to_str().unwrap(),
            cmd,
        ])
        // The metadata cache follows $XDG_CACHE_HOME, so each test gets its
        // own and never reads the developer's real one.
        .env("XDG_CACHE_HOME", cache)
        .output()
        .expect("spawn pkg")
}

#[test]
fn a_warm_cache_lists_without_asking_the_repo() {
    let (base_url, tuf_root, state_root, server, tmp) = served_repo();
    let cache = tmp.path().join("cache");

    let warm = list(&base_url, &tuf_root, &state_root, &cache);
    assert!(warm.status.success(), "stderr: {}", String::from_utf8_lossy(&warm.stderr));
    let online = String::from_utf8_lossy(&warm.stdout).to_string();
    assert!(online.contains("zlib"), "{online}");
    assert!(online.contains(&base_url), "repo column should name the repo:\n{online}");
    assert!(!server.take_hits().is_empty(), "a cold cache is filled from the repo");

    let again = list(&base_url, &tuf_root, &state_root, &cache);
    assert_eq!(String::from_utf8_lossy(&again.stdout), online);
    assert_eq!(server.take_hits(), Vec::<String>::new(), "a listing of local state asks the repo nothing");

    server.shutdown();

    let offline = list(&base_url, &tuf_root, &state_root, &cache);
    assert!(
        offline.status.success(),
        "an unreachable repo must not fail a query about local state; stderr: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&offline.stdout), online);
    assert_eq!(String::from_utf8_lossy(&offline.stderr), "", "nothing was asked, so nothing failed");
}

/// Unreachable with nothing cached is not the same as a repo that publishes
/// nothing: the listing still comes out, the column reads `-`, and the reason
/// is on stderr rather than inferred from an empty column.
#[test]
fn an_uncached_unreachable_repo_still_lists_and_warns() {
    let (base_url, tuf_root, state_root, server, tmp) = served_repo();
    server.shutdown();

    let cold = list(&base_url, &tuf_root, &state_root, &tmp.path().join("empty-cache"));
    assert!(
        cold.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let out = String::from_utf8_lossy(&cold.stdout).to_string();
    let err = String::from_utf8_lossy(&cold.stderr).to_string();
    assert!(out.contains("zlib"), "the installed set is local and must still list:\n{out}");
    assert!(err.contains("nothing cached"), "{err}");
}

/// The installed sets are a fact about this machine. They used to cost a full
/// chain build, and offline that failed the command outright.
#[test]
fn list_sets_answers_offline_from_the_cache() {
    let (base_url, tuf_root, state_root, server, tmp) = served_repo_with(true);
    let cache = tmp.path().join("cache");

    let warm = run(&base_url, &tuf_root, &state_root, &cache, "list-sets");
    assert!(warm.status.success(), "stderr: {}", String::from_utf8_lossy(&warm.stderr));
    let online = String::from_utf8_lossy(&warm.stdout).to_string();
    assert!(online.contains("+sys") && online.contains("1/1"), "{online}");

    server.shutdown();

    let offline = run(&base_url, &tuf_root, &state_root, &cache, "list-sets");
    assert!(offline.status.success(), "stderr: {}", String::from_utf8_lossy(&offline.stderr));
    assert_eq!(String::from_utf8_lossy(&offline.stdout), online);
    assert_eq!(String::from_utf8_lossy(&offline.stderr), "");
}
