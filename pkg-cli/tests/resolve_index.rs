//! Consuming `metadata/resolve-index`: one GET where there were 19,329.
//!
//! The artifact is a hash-pinned target inside the signed `targets.json`, so
//! using it saves round trips and not verification. What these hold is that
//! it is actually used, that it produces the same index the manifests would,
//! and that every way it can be wrong falls back to reading them.

mod support;
use support::{env_lock, set_cache_home, StaticServer};

use std::path::{Path, PathBuf};

use pkg_cli::cmd::Ctx;
use pkg_cli::common::repo::Facet;
use pkg_cli::common::repo_index_for;
use repo_server::{Nvr, PinSet, PublishItem, RESOLVE_INDEX_FILE, RESOLVE_INDEX_V2_FILE};
use sha2::{Digest, Sha256};

use support::{build_payload, current_of, manifest_with_one_file, publish_item, publish_pinned};

fn build_item(name: &str) -> PublishItem {
    let abs_path = format!("/usr/bin/{name}");
    let content = name.as_bytes();
    let m = manifest_with_one_file(name, "1.0.0", &abs_path, content);
    let (m, bytes) = build_payload(m, &abs_path, content);
    publish_item(&m, &bytes)
}

/// Point a target entry at `bytes`.
fn repin(e: &mut pkg_tuf::TargetFile, bytes: &[u8]) {
    e.length = bytes.len() as u64;
    e.hashes.insert("sha256".to_string(), hex::encode(Sha256::digest(bytes)));
}

struct Fixture {
    tmp: tempfile::TempDir,
    repo_root: PathBuf,
    server: StaticServer,
    signer: support::RepoKey,
    names: Vec<String>,
}

fn fixture() -> Fixture {
    fixture_named(
        ["alpha", "beta", "gamma"]
            .iter()
            .map(|n| n.to_string())
            .collect(),
    )
}

/// Comfortably over `index_cache::MIN_MANIFESTS`, so the fixture is in the
/// regime the on-disk index cache exists for.
fn big_fixture() -> Fixture {
    fixture_named(
        (0..pkg_cli::common::index_cache::MIN_MANIFESTS + 8)
            .map(|i| format!("pkg{i:04}"))
            .collect(),
    )
}

fn fixture_named(names: Vec<String>) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(tmp.path().join("state")).unwrap();
    let signer = support::RepoKey::fresh();
    let items: Vec<PublishItem> = names.iter().map(|n| build_item(n)).collect();
    let pins = PinSet { current: current_of(&items), ..Default::default() };
    publish_pinned(&repo_root, &items, pins, &signer);
    let server = StaticServer::new(repo_root.clone());
    Fixture {
        tmp,
        repo_root,
        server,
        signer,
        names,
    }
}

impl Fixture {
    fn ctx(&self) -> Ctx {
        support::ctx(
            self.tmp.path().join("state"),
            self.repo_root.clone(),
            vec![self.server.base_url.clone()],
            vec![self.repo_root.join("metadata/1.root.json")],
        )
    }

    /// A cache home nothing has written, so each call is a genuinely cold
    /// client rather than one reading its own previous run.
    fn cold_cache(&self, tag: &str) -> PathBuf {
        let dir = self.tmp.path().join(format!("cache-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        set_cache_home(&dir);
        dir
    }

    /// A new `pkg` invocation. A client is one snapshot for the length of a
    /// command, so a process playing several commands has to drop it or it
    /// keeps answering from the first one.
    fn next_command(&self) {
        pkg_cli::common::forget_tuf_clients();
    }

    /// Publish one more package and re-pin the whole current set, the way a
    /// real roll does.
    fn publish_one_more(&mut self, name: &str) {
        self.names.push(name.to_string());
        self.names.sort();
        let new = build_item(name);
        // Every fixture package is 1.0.0-1, so the pin set needs no rebuild.
        let current = self
            .names
            .iter()
            .map(|n| (n.clone(), Nvr { version: "1.0.0".into(), release: 1 }))
            .collect();
        let pins = PinSet { current, ..Default::default() };
        publish_pinned(&self.repo_root, std::slice::from_ref(&new), pins, &self.signer);
    }

    /// Drop the index pins entirely, both containers, so the client takes the
    /// path every repo took before the index existed: fetch and parse every
    /// manifest.
    fn unpin_index(&self) {
        self.reseal(|targets| {
            targets.targets.remove(RESOLVE_INDEX_FILE).expect("pinned");
            targets.targets.remove(RESOLVE_INDEX_V2_FILE).expect("pinned");
        });
    }

    /// Drop only the v2 pin: a repo that predates the v2 container.
    fn unpin_v2(&self) {
        self.reseal(|targets| {
            targets.targets.remove(RESOLVE_INDEX_V2_FILE).expect("pinned");
        });
    }

    /// Rewrite one published target's bytes and re-pin them, so the client
    /// accepts the fetch and then has to deal with the content.
    ///
    /// A pkg-meta is pinned by current.json, not targets.json, so its entry is
    /// edited there and targets.json re-pins current.json in turn.
    fn republish_target(&self, key: &str, bytes: &[u8]) {
        self.write_target(key, bytes);
        if key.starts_with("pkgs/") {
            self.edit_current(|map| {
                repin(map.get_mut(key).expect("pinned"), bytes);
            });
            self.reseal(|_| {});
            return;
        }
        self.reseal(|targets| {
            repin(targets.targets.get_mut(key).expect("pinned"), bytes);
        });
    }

    /// Apply `edit` to current.json's target map and write it back. The
    /// following `reseal` re-pins it.
    fn edit_current(&self, edit: impl FnOnce(&mut std::collections::BTreeMap<String, pkg_tuf::TargetFile>)) {
        let path = self.repo_root.join(pkg_fetch_blob::CURRENT_TARGET_KEY);
        let mut map = pkg_tuf::parse_target_map(&std::fs::read(&path).unwrap()).unwrap();
        edit(&mut map);
        let mut targets = serde_json::Map::new();
        for (k, tf) in &map {
            targets.insert(k.clone(), serde_json::to_value(tf).unwrap());
        }
        let mut doc = serde_json::Map::new();
        doc.insert("schema".to_string(), serde_json::Value::from(1u32));
        doc.insert("targets".to_string(), serde_json::Value::Object(targets));
        let bytes = serde_json::to_vec(&serde_json::Value::Object(doc)).unwrap();
        self.write_target(pkg_fetch_blob::CURRENT_TARGET_KEY, &bytes);
    }

    /// Write a target's bytes under its key and, for a `metadata/` target, under
    /// the hash-named copy a consistent-snapshot client reads.
    fn write_target(&self, key: &str, bytes: &[u8]) {
        repo_layout::atomic_write(&self.repo_root.join(key), bytes).unwrap();
        if let Some(base) = key.strip_prefix("metadata/") {
            let sha = hex::encode(Sha256::digest(bytes));
            let hashed = self.repo_root.join(format!("metadata/{sha}.{base}"));
            repo_layout::atomic_write(&hashed, bytes).unwrap();
        }
    }

    /// Take the published index away, both containers, under every name each
    /// is served at.
    fn remove_index(&self) {
        let meta = self.repo_root.join("metadata");
        for e in std::fs::read_dir(&meta).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            let is_index = |base: &str| name == base || name.ends_with(&format!(".{base}"));
            if is_index("resolve-index") || is_index("resolve-index.v2") {
                std::fs::remove_file(meta.join(name)).unwrap();
            }
        }
    }

    /// Re-pin `metadata/current.json` at its on-disk bytes; [`Self::edit_current`] changes the set.
    fn sync_current(&self, targets: &mut pkg_tuf::Targets) {
        let key = pkg_fetch_blob::CURRENT_TARGET_KEY;
        if !targets.targets.contains_key(key) {
            return;
        }
        let bytes = std::fs::read(self.repo_root.join(key)).unwrap();
        repin(targets.targets.get_mut(key).expect("pinned"), &bytes);
    }

    /// Apply `edit` to `targets.json` and re-sign the whole chain above it.
    fn reseal(&self, edit: impl FnOnce(&mut pkg_tuf::Targets)) {
        let meta = self.repo_root.join("metadata");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta.join("targets.json")).unwrap()).unwrap();
        let mut targets: pkg_tuf::Targets = serde_json::from_value(doc["signed"].clone()).unwrap();
        edit(&mut targets);
        targets.version += 1;
        // current.json is pinned by targets.json, so re-pin it at its on-disk bytes.
        self.sync_current(&mut targets);

        let signed = self.signer.tuf.sign_role(targets).unwrap();
        let targets_bytes = signed.to_json_bytes().unwrap();
        repo_layout::atomic_write(&meta.join("targets.json"), &targets_bytes).unwrap();
        let v = signed.signed.version;
        repo_layout::atomic_write(&meta.join(format!("{v}.targets.json")), &targets_bytes).unwrap();

        // The snapshot has to cover the targets we just re-signed, or the
        // client refuses the whole view and we would be testing the wrong
        // rejection.
        let snap_doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta.join("snapshot.json")).unwrap()).unwrap();
        let mut snapshot: pkg_tuf::Snapshot =
            serde_json::from_value(snap_doc["signed"].clone()).unwrap();
        snapshot.version += 1;
        let m = snapshot
            .meta
            .get_mut("targets.json")
            .expect("targets in snapshot");
        m.version = signed.signed.version;
        m.length = Some(targets_bytes.len() as u64);
        if let Some(h) = m.hashes.as_mut() {
            h.insert(
                "sha256".to_string(),
                hex::encode(Sha256::digest(&targets_bytes)),
            );
        }
        let signed_snap = self.signer.tuf.sign_role(snapshot).unwrap();
        let snap_bytes = signed_snap.to_json_bytes().unwrap();
        repo_layout::atomic_write(&meta.join("snapshot.json"), &snap_bytes).unwrap();
        let v = signed_snap.signed.version;
        repo_layout::atomic_write(&meta.join(format!("{v}.snapshot.json")), &snap_bytes).unwrap();

        let ts_doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta.join("timestamp.json")).unwrap()).unwrap();
        let mut timestamp: pkg_tuf::Timestamp =
            serde_json::from_value(ts_doc["signed"].clone()).unwrap();
        timestamp.version += 1;
        let m = timestamp
            .meta
            .get_mut("snapshot.json")
            .expect("snapshot in timestamp");
        m.version = signed_snap.signed.version;
        m.length = Some(snap_bytes.len() as u64);
        if let Some(h) = m.hashes.as_mut() {
            h.insert(
                "sha256".to_string(),
                hex::encode(Sha256::digest(&snap_bytes)),
            );
        }
        let signed_ts = self.signer.tuf.sign_role(timestamp).unwrap();
        repo_layout::atomic_write(
            &meta.join("timestamp.json"),
            &signed_ts.to_json_bytes().unwrap(),
        )
        .unwrap();
    }
}

/// `metadata/targets.json`, or the `<V>.targets.json` a consistent-snapshot
/// client reads.
fn is_targets_fetch(hit: &str) -> bool {
    hit.starts_with("metadata/") && hit.ends_with("targets.json")
}

fn pkg_meta_gets(hits: &[String]) -> Vec<&String> {
    hits.iter().filter(|h| h.ends_with("/pkg-meta")).collect()
}

fn names_of(idx: &pkg_resolve::RepoIndex) -> Vec<String> {
    let mut v: Vec<String> = idx.manifests().map(|m| m.package.name.clone()).collect();
    v.sort();
    v
}

/// The whole point: a cold client builds its index from one target and asks
/// the network for no manifests at all.
#[test]
fn a_cold_client_fetches_the_index_and_no_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("a");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    assert_eq!(names_of(&idx), f.names);

    let hits = f.server.take_hits();
    assert!(
        pkg_meta_gets(&hits).is_empty(),
        "a published index means no manifest GETs: {hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.ends_with("resolve-index.v2")),
        "the v2 index itself was not fetched: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.ends_with("resolve-index")),
        "v1 is fetched only when v2 is not published: {hits:?}"
    );
}

/// It has to be the same index, not merely a fast one: same packages, same
/// deps, same payload refs, same order.
#[test]
fn the_index_agrees_with_reading_the_manifests() {
    let _g = env_lock();
    let f = fixture();

    f.cold_cache("from-index");
    let from_index = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");

    // Take the artifact away so the same facet has to read manifests.
    f.cold_cache("from-manifests");
    f.remove_index();
    let from_manifests = repo_index_for(&f.ctx(), Facet::Resolve).expect("manifest walk");

    let a: Vec<_> = from_index.manifests().collect();
    let b: Vec<_> = from_manifests.manifests().collect();
    assert_eq!(
        a, b,
        "the published index differs from the manifests it summarizes"
    );
}

/// A repo that advertises an index it cannot serve is a repo problem, not a
/// reason to fail a command the manifests can answer.
#[test]
fn an_unservable_index_falls_back_to_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("unservable");
    f.remove_index();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(names_of(&idx), f.names);
    assert_eq!(
        pkg_meta_gets(&f.server.take_hits()).len(),
        3,
        "read every manifest instead"
    );
}

/// Bytes that do not decode are a miss, not a partial index.
#[test]
fn an_undecodable_index_falls_back_to_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("undecodable");
    f.republish_target(RESOLVE_INDEX_V2_FILE, b"this is not a resolution index");
    f.republish_target(RESOLVE_INDEX_FILE, b"this is not a resolution index either");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(names_of(&idx), f.names);
    assert_eq!(pkg_meta_gets(&f.server.take_hits()).len(), 3);
}

/// A repo that still publishes v1 holds nothing above schema 1, so a v2 that
/// will not decode is no reason to leave the index path.
#[test]
fn an_undecodable_v2_falls_back_to_v1() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("v2-broken");
    f.republish_target(RESOLVE_INDEX_V2_FILE, b"this is not a resolution index");
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    assert_eq!(names_of(&idx), f.names);
    let hits = f.server.take_hits();
    assert!(pkg_meta_gets(&hits).is_empty(), "v1 answered: {hits:?}");
    assert!(hits.iter().any(|h| h.ends_with("resolve-index")), "{hits:?}");
}

/// Two entries for one key keep the count right while another key goes
/// unnamed, and an unnamed sibling reads as shed. Refused, not believed.
#[test]
fn an_index_naming_a_manifest_twice_is_not_believed() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("dup-a");
    let full = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    let mut ms: Vec<pkg_format::Manifest> = full.manifests().cloned().collect();
    pkg_format::index::canonical_order(&mut ms);
    ms[2] = ms[1].clone();
    let dup = pkg_format::index::encode_v2(&ms);
    f.republish_target(RESOLVE_INDEX_V2_FILE, &dup);
    f.republish_target(RESOLVE_INDEX_FILE, &pkg_format::index::encode(&ms));

    f.cold_cache("dup-b");
    f.next_command();
    f.server.take_hits();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(names_of(&idx), f.names, "the duplicate must not stand in for the missing one");
    assert_eq!(pkg_meta_gets(&f.server.take_hits()).len(), 3);
}

/// bundle create builds what another system installs; it stops like upgrade.
#[test]
fn bundle_create_stops_while_a_package_needs_a_newer_pkg() {
    let _g = env_lock();
    let f = big_fixture();
    publish_v2_with_schema_9(&f, "pkg0001");
    f.cold_cache("bundle-stop");
    f.next_command();
    let key = f.tmp.path().join("build.key");
    std::fs::write(&key, [7u8; 32]).unwrap();
    let out = f.tmp.path().join("p.bundle");
    let err = try_run_pkg(
        &f,
        &["bundle", "create", "--output", out.to_str().unwrap(), "--closure", "pkg0002", "--sign-key", key.to_str().unwrap()],
    )
    .expect_err("refused")
    .to_string();
    assert!(err.contains("schema 9") && err.contains("nothing was changed"), "{err}");
    assert!(!out.exists());
}

/// An index that decodes but describes a different set than the pointer does
/// is a producer/consumer disagreement. The manifests are the source of
/// truth, so it loses.
#[test]
fn an_index_that_does_not_cover_the_pointer_falls_back() {
    let _g = env_lock();
    let f = fixture();

    // A valid index over two of the three current packages.
    f.cold_cache("short-a");
    let full = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    let mut short: Vec<pkg_format::Manifest> = full.manifests().take(2).cloned().collect();
    pkg_format::index::canonical_order(&mut short);
    f.republish_target(RESOLVE_INDEX_V2_FILE, &pkg_format::index::encode_v2(&short));

    f.cold_cache("short-b");
    f.next_command();
    f.server.take_hits();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("falls back");
    assert_eq!(
        names_of(&idx),
        f.names,
        "the short index must not be believed"
    );
    assert_eq!(pkg_meta_gets(&f.server.take_hits()).len(), 3);
}

/// The index carries no file lists beyond what resolution reads, so a request
/// for whole manifests must never be answered from it.
#[test]
fn a_full_facet_request_ignores_the_index() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("full");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("index");
    assert_eq!(
        pkg_meta_gets(&f.server.take_hits()).len(),
        3,
        "Full must read manifests"
    );
    for m in idx.manifests() {
        assert!(!m.files.is_empty(), "a Full index must carry file lists");
    }
}

/// Every target the client caches is re-hashed against the pin `targets.json`
/// carries, and the index is a target like any other. Without that check a
/// cache entry is an unsigned side channel into resolution -- the fetch is
/// verified once and then trusted forever off disk.
#[test]
fn a_tampered_cached_index_is_refused_and_dropped() {
    let _g = env_lock();
    let f = fixture();
    let cache_home = f.cold_cache("tamper");

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    assert_eq!(names_of(&idx), f.names);
    let entries = support::files_under(&cache_home.join("pkg/targets/data"));
    // The resolve index and current.json, and nothing else. Both are single
    // hash-pinned targets that change only when the repo rolls, so both are
    // cached; no per-manifest target is, because the index answered.
    assert_eq!(
        entries.len(),
        2,
        "only the index and current.json should have been cached: {entries:?}"
    );

    // Well-formed and decodable, but not the bytes the pin names. A parse
    // failure would be caught by the decode path anyway; this is the case
    // that needs the hash.
    let forged = pkg_format::index::encode_v2(std::slice::from_ref(&manifest_with_one_file(
        "pwned",
        "9.9.9",
        "/usr/bin/pwned",
        b"pwned",
    )));
    assert!(
        pkg_format::index::decode_v2(&forged).is_some(),
        "the forgery must be readable"
    );
    // By content, not position: the entries are named by hash, and the
    // first by path order happens to be current.json.
    let is_index = |p: &&PathBuf| {
        std::fs::read(p).ok().and_then(|b| pkg_format::index::decode_v2(&b)).is_some()
    };
    let indexes: Vec<&PathBuf> = entries.iter().filter(is_index).collect();
    assert_eq!(indexes.len(), 1, "{entries:?}");
    let index_entry = indexes[0].clone();
    let current_entry = entries.iter().find(|p| **p != index_entry).unwrap().clone();
    let current_before = std::fs::read(&current_entry).unwrap();
    std::fs::write(&index_entry, &forged).unwrap();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index after tampering");
    assert_eq!(
        names_of(&idx),
        f.names,
        "bytes that do not match the pin must never reach resolution"
    );
    // Dropped and re-fetched, not left to fail again. The path is derived
    // from the pinned hash, so the repaired entry lands back at it.
    assert_ne!(
        std::fs::read(&index_entry).expect("entry repaired"),
        forged,
        "the forgery was left in the cache to be re-read next run"
    );
    assert_eq!(std::fs::read(&current_entry).unwrap(), current_before);
}

/// Files under the on-disk index cache, which is where a whole built index
/// lands so the next run does not rebuild it.
fn cached_indexes(cache_home: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(cache_home.join("pkg/index")) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        // One entry is two files; the .idx is the entry.
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .collect();
    out.sort();
    out
}

/// The walk a Full request takes, since the index carries no file lists:
/// fetch and parse the manifests, but only the ones that moved. A roll
/// re-pins every manifest, so "what moved" has to come from the
/// per-manifest hashes, not from the pointer.
#[test]
fn a_roll_over_the_manifest_path_reads_only_the_new_manifest() {
    let _g = env_lock();
    let mut f = big_fixture();
    f.unpin_index();
    f.cold_cache("reuse");
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("cold index");
    assert_eq!(names_of(&idx), f.names);
    assert_eq!(
        pkg_meta_gets(&f.server.take_hits()).len(),
        f.names.len(),
        "a cold client reads every manifest"
    );

    f.publish_one_more("zzz");
    f.unpin_index();
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("index after the roll");
    assert!(
        names_of(&idx).contains(&"zzz".to_string()),
        "the package published by the roll is missing from the index"
    );
    assert_eq!(names_of(&idx), f.names);
    let hits = f.server.take_hits();
    let fetched = pkg_meta_gets(&hits);
    assert_eq!(
        fetched.len(),
        1,
        "only the new manifest should be read: {fetched:?}"
    );
    assert!(fetched[0].contains("zzz"), "{fetched:?}");
}

/// A manifest the client cannot read is part of the answer, not a reason to
/// throw the answer away. The entry records which keys were skipped and a hit
/// reports them again -- so the operator keeps being told, and a repo with one
/// permanently broken manifest still gets a warm index.
///
/// Refusing to cache instead is what the old rule did, and it meant every
/// history build against a repo like Common re-parsed everything forever:
/// archive.json is append-only, so a manifest that does not parse never
/// parses and never goes away.
#[test]
fn an_index_with_a_skipped_manifest_is_cached_with_the_skip_recorded() {
    let _g = env_lock();
    let f = big_fixture();
    f.unpin_index();

    // Pinned to bytes the client will accept and then fail to parse, so it
    // skips exactly one manifest instead of refusing the repo.
    f.cold_cache("gap");
    repo_index_for(&f.ctx(), Facet::Full).expect("index");
    let key = f
        .server
        .take_hits()
        .into_iter()
        .find(|h| h.ends_with("/pkg-meta") && h.contains("pkg0000"))
        .expect("a manifest was fetched");
    f.republish_target(&key, b"this is not a manifest\n");

    let cache_home = f.cold_cache("gap2");
    f.next_command();

    let idx = repo_index_for(&f.ctx(), Facet::Full).expect("index with a gap");
    assert_eq!(
        idx.manifests().count(),
        f.names.len() - 1,
        "one manifest should be skipped"
    );
    assert_eq!(
        cached_indexes(&cache_home).len(),
        1,
        "an index missing a manifest is still worth keeping"
    );

    // And the hit is the same index, without re-reading anything.
    f.next_command();
    f.server.take_hits();
    let again = repo_index_for(&f.ctx(), Facet::Full).expect("index from the cache");
    assert_eq!(names_of(&again), names_of(&idx));
    assert!(
        pkg_meta_gets(&f.server.take_hits()).is_empty(),
        "the incomplete index was rebuilt rather than read back"
    );
}

/// An unreadable manifest leaves its name incomplete in the chain, fresh and
/// from the cache, so upgrade cannot read its absence as a dropped subpkg.
#[test]
fn a_skipped_manifest_marks_its_name_incomplete_in_the_chain() {
    let _g = env_lock();
    let f = big_fixture();
    f.unpin_index();
    f.cold_cache("incomplete-seed");
    repo_index_for(&f.ctx(), Facet::Full).expect("index");
    let key = f
        .server
        .take_hits()
        .into_iter()
        .find(|h| h.ends_with("/pkg-meta") && h.contains("pkg0000"))
        .expect("a manifest was fetched");
    f.republish_target(&key, b"this is not a manifest\n");

    f.cold_cache("incomplete");
    for run in ["fresh", "cached"] {
        f.next_command();
        let chain = pkg_cli::common::build_chain(&f.ctx(), false, Facet::Full).expect("chain");
        assert!(chain.incomplete("pkg0000"), "{run}: skipped name not marked");
        assert!(!chain.incomplete("pkg0001"), "{run}: a readable name marked");
    }
}

/// A pin file the signed metadata lists but the server cannot produce is a
/// failure, not a repo that publishes no pins: falling back to the pointer
/// would drop its consume edge and stream for that one command.
#[test]
fn a_listed_pin_file_that_cannot_be_fetched_fails_the_chain() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("pins-gone");
    let meta = f.repo_root.join("metadata");
    for e in std::fs::read_dir(&meta).unwrap() {
        let name = e.unwrap().file_name().into_string().unwrap();
        if name.ends_with("provisional_pins.json") {
            std::fs::remove_file(meta.join(name)).unwrap();
        }
    }
    f.next_command();
    let err = match pkg_cli::common::build_chain(&f.ctx(), false, Facet::Full) {
        Ok(_) => panic!("a 404 on a listed pin file read as no pins"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("provisional_pins.json"), "{err}");
}

/// Planning reads heads; applying reads whole manifests, through the same
/// target cache. That second read is what a `pkg install` lays files down
/// from, so it re-hashes against the pin exactly like the first one -- and a
/// forged entry has to be refused there too.
#[test]
fn a_tampered_cached_manifest_is_refused_when_the_engine_asks_for_it() {
    use pkg_install::ManifestSource;

    let _g = env_lock();
    let f = fixture();
    let cache_home = f.cold_cache("full");

    let ctx = f.ctx();
    // A Full build puts every current manifest in the target cache, which is
    // where the engine's read is meant to land.
    repo_index_for(&ctx, Facet::Full).expect("full index");
    let idx = repo_index_for(&ctx, Facet::Resolve).expect("index");
    let head = idx
        .manifests()
        .find(|m| m.package.name == "alpha")
        .expect("alpha");
    let selected = pkg_resolve::Selected::from_manifest(head);

    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let whole = source.full(&selected).expect("whole manifest").into_owned();
    assert!(
        !whole.files.is_empty(),
        "a whole manifest carries its file list"
    );
    drop(source);

    let entry = support::files_under(&cache_home.join("pkg/targets/data"))
        .into_iter()
        .find(|p| {
            std::fs::read(p)
                .ok()
                .and_then(|b| pkg_format::parse(&b).ok())
                .is_some_and(|m| m.package.name == "alpha")
        })
        .expect("the manifest the engine asked for was cached");

    let mut forged = whole.clone();
    forged.package.version = "9.9.9".into();
    std::fs::write(&entry, pkg_format::canonical_bytes(&forged)).unwrap();

    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let again = source
        .full(&selected)
        .expect("whole manifest after tampering")
        .into_owned();
    assert_eq!(
        again, whole,
        "a cache entry that is not what it claims must be refused"
    );
}

/// Planning off the index caches no manifests, so the first apply fetches each
/// one it lays down. The second must not: an install of the same closure
/// twice was fetching every manifest twice, because the engine's read had its
/// own copy of the cache lookup and none of the store.
#[test]
fn the_manifest_the_engine_fetches_is_cached_for_the_next_run() {
    use pkg_install::ManifestSource;

    let _g = env_lock();
    let f = fixture();
    f.cold_cache("engine-store");

    let ctx = f.ctx();
    let idx = repo_index_for(&ctx, Facet::Resolve).expect("index");
    let head = idx
        .manifests()
        .find(|m| m.package.name == "alpha")
        .expect("alpha");
    let selected = pkg_resolve::Selected::from_manifest(head);

    f.server.take_hits();
    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let first = source.full(&selected).expect("whole manifest").into_owned();
    drop(source);
    let hits = f.server.take_hits();
    assert_eq!(
        pkg_meta_gets(&hits).len(),
        1,
        "the first apply reads the manifest over the network: {hits:?}"
    );

    let source = pkg_cli::common::full_manifests::FullManifests::new(&ctx, &idx).expect("source");
    let second = source.full(&selected).expect("whole manifest").into_owned();
    let hits = f.server.take_hits();
    assert_eq!(second, first, "the cached read must be the same manifest");
    assert!(
        pkg_meta_gets(&hits).is_empty(),
        "the second apply re-fetched a manifest it already had: {hits:?}"
    );
}

/// The last per-command cost that grew with the repo. `targets.json` is 4.0
/// MiB against Common and was re-downloaded by every command, even though the
/// timestamp -- 475 bytes, signed, fetched first -- already says whether it
/// can have moved.
#[test]
fn an_unrolled_repo_does_not_re_fetch_the_target_list() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("roles");

    f.server.take_hits();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("cold index");
    assert_eq!(names_of(&idx), f.names);
    let cold = f.server.take_hits();
    assert!(
        cold.iter().any(|h| is_targets_fetch(h)),
        "a cold client has to read the target list: {cold:?}"
    );

    // A second command, same repo, nothing published in between.
    f.next_command();
    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("warm index");
    assert_eq!(
        names_of(&idx),
        f.names,
        "the cached chain must build the same index"
    );
    let warm = f.server.take_hits();
    assert!(
        !warm.iter().any(|h| is_targets_fetch(h)),
        "an unrolled repo re-fetched the target list: {warm:?}"
    );
    assert!(
        warm.iter().any(|h| h == "metadata/timestamp.json"),
        "freshness still has to be checked every command: {warm:?}"
    );
}

/// And a roll has to be seen. The timestamp pins a new snapshot, so the
/// cached chain is stale and must not be served back.
#[test]
fn a_roll_is_picked_up_through_the_cached_chain() {
    let _g = env_lock();
    let mut f = fixture();
    f.cold_cache("roles-roll");
    repo_index_for(&f.ctx(), Facet::Resolve).expect("cold index");

    f.publish_one_more("delta");
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index after the roll");
    assert!(
        names_of(&idx).contains(&"delta".to_string()),
        "the roll was invisible behind the cached chain: {:?}",
        names_of(&idx)
    );
    let hits = f.server.take_hits();
    assert!(
        hits.iter().any(|h| is_targets_fetch(h)),
        "a rolled repo has to read the new target list: {hits:?}"
    );
}

fn all_names(f: &Fixture) -> std::collections::BTreeSet<String> {
    f.names.iter().cloned().collect()
}

/// What `name=N-V-R` resolves against: the archived builds of the named
/// packages, through the same target cache the current set uses.
#[test]
fn a_history_build_reuses_the_target_cache() {
    let _g = env_lock();
    let mut f = fixture();
    f.cold_cache("history");

    // A superseded build, so archive.json says more than targets.json does.
    f.publish_one_more("alpha2");
    f.next_command();
    f.server.take_hits();

    let hist = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("history");
    let cold = pkg_meta_gets(&f.server.take_hits()).len();
    assert!(cold > 0, "a cold history build has to read manifests");
    assert!(
        hist.manifests().count() >= f.names.len(),
        "history covers at least the current set"
    );

    f.next_command();
    let again = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("history again");
    let warm = f.server.take_hits();
    assert!(
        pkg_meta_gets(&warm).is_empty(),
        "a second history build re-fetched manifests it already had: {warm:?}"
    );
    assert_eq!(
        names_of(&again),
        names_of(&hist),
        "the cached history build must be the same index"
    );
}

/// archive.json is append-only, so a build whose pkg-meta the repo no longer
/// serves stays listed. Base named an openssl build it 404ed, and every
/// explicit-version install failed on it. A 404 skips that one manifest; a
/// body that fails its pin still refuses the repo.
#[test]
fn a_history_build_survives_a_listed_manifest_the_repo_no_longer_serves() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("history-gap");
    pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("history");
    let hits = f.server.take_hits();
    let gone = pkg_meta_gets(&hits)
        .into_iter()
        .find(|h| h.contains("beta"))
        .expect("beta's manifest was fetched")
        .clone();
    let tampered = pkg_meta_gets(&hits)
        .into_iter()
        .find(|h| h.contains("gamma"))
        .expect("gamma's manifest was fetched")
        .clone();
    std::fs::remove_file(f.repo_root.join(&gone)).unwrap();

    f.cold_cache("history-gap2");
    f.next_command();
    // beta is still current, so the published index answers for it; only
    // its archived copy is gone.
    let hist = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
        .expect("a 404 on one archived manifest must not fail the build");
    assert!(names_of(&hist).contains(&"gamma".to_string()));

    std::fs::write(f.repo_root.join(&tampered), b"not what the archive pins\n").unwrap();
    f.cold_cache("history-gap3");
    f.next_command();
    assert!(
        pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &all_names(&f))
        .map(|cr| cr.index)
            .is_err(),
        "a manifest that fails its pin was skipped like a 404"
    );
}

/// An explicit version reads the archive for the names it pins and nothing
/// else. Folding all of history in was one GET per archived pkg-meta --
/// 38,293 against Common -- to answer for one package.
#[test]
fn a_history_build_fetches_only_the_named_packages() {
    let _g = env_lock();
    let f = big_fixture();
    f.cold_cache("history-scoped");
    f.next_command();
    f.server.take_hits();

    let names: std::collections::BTreeSet<String> = ["pkg0003".to_string()].into();
    let hist = pkg_cli::common::repo_index_for_history(&f.ctx(), Facet::Resolve, &names)
        .map(|cr| cr.index)
        .expect("history");
    assert_eq!(names_of(&hist), f.names, "the current set is still all there");

    let hits = f.server.take_hits();
    let metas = pkg_meta_gets(&hits);
    assert_eq!(metas.len(), 1, "one named package, one archived manifest: {hits:?}");
    assert!(metas[0].contains("pkg0003"), "fetched the wrong manifest: {hits:?}");
}

/// The current set reaches the index through `current.json` when the repo pins
/// one, and through the `pkgs/` entries in `targets.json` when it does not.
/// Both must produce the same index: during the transition the producer writes
/// the entries to both files, and a repo whose producer predates the split has
/// only the second.
#[test]
fn the_index_is_the_same_whether_current_json_is_pinned_or_not() {
    let _g = env_lock();
    let f = big_fixture();
    // Full, because a Resolve request would take the published one-target
    // index and the enumeration would never decide anything.
    f.unpin_index();

    f.cold_cache("with-current");
    let with = repo_index_for(&f.ctx(), Facet::Full).expect("index via current.json");
    assert_eq!(names_of(&with), f.names);

    // Turn it into a pre-split repo: the entries go back into targets.json and
    // current.json goes away. That shape is the only one the fallback exists
    // for -- a repo the new producer rolled has no duplicate to fall back to.
    let map = pkg_tuf::parse_target_map(
        &std::fs::read(f.repo_root.join(pkg_fetch_blob::CURRENT_TARGET_KEY)).unwrap(),
    )
    .unwrap();
    f.reseal(|targets| {
        for (k, tf) in map {
            targets.targets.insert(k, tf);
        }
        targets.targets.remove(pkg_fetch_blob::CURRENT_TARGET_KEY);
    });
    f.next_command();

    f.cold_cache("without-current");
    let without = repo_index_for(&f.ctx(), Facet::Full).expect("index via targets.json");
    assert_eq!(
        names_of(&without),
        names_of(&with),
        "the fallback must reach the same current set"
    );
}

/// Through repos.d rather than `--repo-url`: `bundle create` resolves against
/// the configured chain or a local dir, never the flag pair.
fn run_pkg(f: &Fixture, args: &[&str]) {
    try_run_pkg(f, args).expect("command succeeds");
}

fn try_run_pkg(f: &Fixture, args: &[&str]) -> Result<(), pkg_cli::cmd::Error> {
    use clap::Parser;
    let state = f.tmp.path().join("state");
    let repos_d = f.tmp.path().join("repos.d");
    std::fs::create_dir_all(&repos_d).unwrap();
    std::fs::write(
        repos_d.join("test.toml"),
        format!(
            "name = \"test\"\nurl = \"{}\"\ntuf_root = \"{}\"\n",
            f.server.base_url,
            f.repo_root.join("metadata/1.root.json").display()
        ),
    )
    .unwrap();
    let mut argv: Vec<String> = [
        "pkg",
        "--state-root",
        state.to_str().unwrap(),
        "--repos-dir",
        repos_d.to_str().unwrap(),
        "--config",
        f.tmp.path().join("no-pkg.toml").to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(args.iter().map(|s| s.to_string()));
    let cli = pkg_cli::cli::Cli::try_parse_from(argv).expect("argv parses");
    pkg_cli::cmd::dispatch(cli).map(drop)
}

/// A bundle carries whole manifests, but only its own: resolution reads the
/// published index, and the one packed package is the one pkg-meta fetched.
#[test]
fn bundle_create_fetches_only_the_manifests_it_packs() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("bundle");
    f.next_command();
    let key = f.tmp.path().join("build.key");
    std::fs::write(&key, [7u8; 32]).unwrap();
    let out = f.tmp.path().join("alpha.bundle");
    f.server.take_hits();

    run_pkg(
        &f,
        &[
            "bundle",
            "create",
            "--output",
            out.to_str().unwrap(),
            "--closure",
            "alpha",
            "--sign-key",
            key.to_str().unwrap(),
        ],
    );

    let hits = f.server.take_hits();
    let metas = pkg_meta_gets(&hits);
    assert_eq!(metas.len(), 1, "one packed package, one manifest: {hits:?}");
    assert!(metas[0].contains("alpha"), "fetched the wrong manifest: {hits:?}");
    assert!(out.exists(), "no bundle written");
}

/// Planning an upgrade reads heads; a system with nothing to upgrade needs
/// no whole manifest at all.
#[test]
fn stage_update_on_an_empty_system_fetches_no_manifests() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("stage");
    f.next_command();
    f.server.take_hits();

    run_pkg(&f, &["stage-update", "--dry-run"]);

    let hits = f.server.take_hits();
    assert!(
        pkg_meta_gets(&hits).is_empty(),
        "nothing installed, nothing to plan, yet manifests were fetched: {hits:?}"
    );
}

/// A cold client facing a repo whose index cannot answer is refused, naming
/// the repo and why, rather than walking every manifest one GET at a time.
#[test]
fn a_broken_index_on_a_big_repo_is_refused_rather_than_walked() {
    let _g = env_lock();
    type Breaker = fn(&Fixture);
    let breaks: [(&str, Breaker); 2] = [
        ("unpinned", |f| f.unpin_index()),
        ("undecodable", |f| {
            f.republish_target(RESOLVE_INDEX_V2_FILE, b"not an index");
            f.republish_target(RESOLVE_INDEX_FILE, b"not an index either");
        }),
    ];
    for (tag, break_it) in breaks {
        let f = big_fixture();
        break_it(&f);
        f.cold_cache(&format!("refuse-{tag}"));
        f.next_command();
        f.server.take_hits();

        let e = repo_index_for(&f.ctx(), Facet::Resolve)
            .expect_err(&format!("{tag}: a whole-repo walk was taken"))
            .to_string();
        assert!(e.contains(&f.server.base_url), "{tag}: repo not named: {e}");
        assert!(e.contains("refused"), "{tag}: {e}");
        assert!(
            pkg_meta_gets(&f.server.take_hits()).is_empty(),
            "{tag}: manifests were fetched before refusing"
        );
    }
}

/// The bound is on GETs, not on the set: a client whose target cache already
/// holds the manifests answers from it when the index breaks.
#[test]
fn a_warm_target_cache_rides_out_a_broken_index() {
    let _g = env_lock();
    let f = big_fixture();
    f.cold_cache("warm-broken");
    repo_index_for(&f.ctx(), Facet::Full).expect("warm the target cache");

    f.republish_target(RESOLVE_INDEX_V2_FILE, b"not an index");
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("answered from the cache");
    assert_eq!(names_of(&idx), f.names);
    assert!(
        pkg_meta_gets(&f.server.take_hits()).is_empty(),
        "a warm cache still went to the network"
    );
}

/// The chain build reads each repo's pin file, and `FullManifests` reads it
/// again for the consume edge. The second read is a verified cache hit.
#[test]
fn an_install_fetches_the_pin_file_at_most_once() {
    let _g = env_lock();
    let f = fixture();
    f.cold_cache("pins-once");
    for (round, want) in [("cold", 1), ("warm", 0)] {
        f.next_command();
        f.server.take_hits();
        run_pkg(&f, &["install", "--dry-run", "alpha"]);
        let hits = f.server.take_hits();
        let pins = hits.iter().filter(|h| h.ends_with(".provisional_pins.json")).count();
        assert_eq!(pins, want, "{round}: {hits:?}");
    }
}

/// A repo that predates the v2 container is read through v1, still one GET.
#[test]
fn a_repo_without_v2_is_read_through_v1() {
    let _g = env_lock();
    let f = fixture();
    f.unpin_v2();
    f.cold_cache("v1-only");
    f.next_command();
    f.server.take_hits();

    let idx = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    assert_eq!(names_of(&idx), f.names);
    let hits = f.server.take_hits();
    assert!(pkg_meta_gets(&hits).is_empty(), "{hits:?}");
    assert!(hits.iter().any(|h| h.ends_with("resolve-index")), "v1 was not fetched: {hits:?}");
}

/// `name`'s current manifests, re-published in the v2 index as entries in
/// schema 9, which this pkg reads as stubs.
fn publish_v2_with_schema_9(f: &Fixture, name: &'static str) {
    f.cold_cache("seed-v2");
    f.next_command();
    let full = repo_index_for(&f.ctx(), Facet::Resolve).expect("index");
    let mut ms: Vec<pkg_format::Manifest> = full.manifests().cloned().collect();
    pkg_format::index::canonical_order(&mut ms);
    // A fn pointer cannot capture `name`; the fixture names are fixed.
    let derive: fn(&pkg_format::Manifest) -> u32 = match name {
        "pkg0001" => |m| if m.package.name == "pkg0001" { 9 } else { 1 },
        _ => unreachable!("add a case for {name}"),
    };
    f.republish_target(RESOLVE_INDEX_V2_FILE, &pkg_format::index::encode_v2_derived(&ms, derive));
}

/// A v2 entry newer than this pkg is a package the chain pins but this pkg
/// cannot read: held as incomplete, with the schema, fresh and from the cache,
/// and never fetched manifest by manifest.
#[test]
fn a_v2_stub_marks_its_name_as_needing_a_newer_pkg() {
    let _g = env_lock();
    let f = big_fixture();
    publish_v2_with_schema_9(&f, "pkg0001");

    let cache_home = f.cold_cache("stub");
    for run in ["fresh", "cached"] {
        f.next_command();
        f.server.take_hits();
        let chain = pkg_cli::common::build_chain(&f.ctx(), false, Facet::Resolve).expect("chain");
        assert!(chain.incomplete("pkg0001"), "{run}");
        assert_eq!(chain.needs_schema("pkg0001"), Some(9), "{run}");
        assert_eq!(chain.needs_schema("pkg0002"), None, "{run}");
        assert_eq!(
            chain.needs_newer_pkg().into_iter().collect::<Vec<_>>(),
            vec![("pkg0001".to_string(), 9)],
            "{run}"
        );
        let idx = chain.shadowed_index();
        assert!(!idx.manifests().any(|m| m.package.name == "pkg0001"), "{run}: a stub is not a manifest");
        assert_eq!(idx.manifests().count(), f.names.len() - 1, "{run}");
        assert!(pkg_meta_gets(&f.server.take_hits()).is_empty(), "{run}: stubs are not walked");
    }
    assert_eq!(cached_indexes(&cache_home).len(), 1, "an index with stubs is cached");
}

/// The per-manifest path reaches the same answer when there is no index: a
/// pkg-meta in a newer schema is a schema, not a broken manifest.
#[test]
fn a_too_new_manifest_marks_its_name_as_needing_a_newer_pkg() {
    let _g = env_lock();
    let f = big_fixture();
    f.unpin_index();
    f.cold_cache("too-new-seed");
    repo_index_for(&f.ctx(), Facet::Full).expect("index");
    let key = f
        .server
        .take_hits()
        .into_iter()
        .find(|h| h.ends_with("/pkg-meta") && h.contains("pkg0000"))
        .expect("a manifest was fetched");
    let body = std::fs::read(f.repo_root.join(&key)).unwrap();
    f.republish_target(&key, &[b"schema = 9\n\n".as_slice(), &body].concat());

    f.cold_cache("too-new");
    for run in ["fresh", "cached"] {
        f.next_command();
        let chain = pkg_cli::common::build_chain(&f.ctx(), false, Facet::Full).expect("chain");
        assert_eq!(chain.needs_schema("pkg0000"), Some(9), "{run}");
        assert_eq!(chain.needs_schema("pkg0001"), None, "{run}");
    }
}

/// While anything in the chain needs a newer pkg, nothing installs or
/// upgrades from it, readable or not: the way forward is upgrading pkg.
#[test]
fn every_change_from_the_chain_stops_while_a_package_needs_a_newer_pkg() {
    let _g = env_lock();
    let f = big_fixture();
    publish_v2_with_schema_9(&f, "pkg0001");
    f.cold_cache("stop");
    for args in [
        &["install", "--dry-run", "pkg0001"][..],
        &["install", "--dry-run", "pkg0002"],
        &["install", "--dry-run", "pkg0002=1.0.0"],
        &["upgrade", "--dry-run"],
        &["stage-update"],
    ] {
        f.next_command();
        let err = try_run_pkg(&f, args).expect_err(&format!("{args:?} must stop")).to_string();
        // The fixture publishes no pkg package, so upgrading pkg is no way out.
        for want in ["schema 9", "pkg0001", "nothing was changed", "No pkg that reads schema 9 is published yet"] {
            assert!(err.contains(want), "{args:?}: {want:?} missing: {err}");
        }
    }
}

/// `pkg/bin` and a consumer of it, both readable, plus `foo` whose v2 entry
/// is schema 9 unless `pkg_too`, in which case pkg's is as well.
fn self_upgrade_fixture(pkg_too: bool) -> Fixture {
    let f = fixture_named(["foo", "pkg"].iter().map(|n| n.to_string()).collect());
    f.cold_cache("self-seed");
    f.next_command();
    let full = repo_index_for(&f.ctx(), Facet::Full).expect("index");
    support::seed_installed(&f.tmp.path().join("state"), &full.manifests().cloned().collect::<Vec<_>>());
    let mut ms: Vec<pkg_format::Manifest> =
        repo_index_for(&f.ctx(), Facet::Resolve).expect("index").manifests().cloned().collect();
    pkg_format::index::canonical_order(&mut ms);
    let derive: fn(&pkg_format::Manifest) -> u32 = if pkg_too {
        |m| if m.package.name == "foo" || m.package.name == "pkg" { 9 } else { 1 }
    } else {
        |m| if m.package.name == "foo" { 9 } else { 1 }
    };
    f.republish_target(RESOLVE_INDEX_V2_FILE, &pkg_format::index::encode_v2_derived(&ms, derive));
    f
}

#[test]
fn pkg_can_still_upgrade_itself_while_the_rest_stops() {
    let _g = env_lock();
    let f = self_upgrade_fixture(false);
    f.cold_cache("self");
    f.next_command();
    try_run_pkg(&f, &["upgrade", "--dry-run", "pkg"]).expect("the self-upgrade is the way out");
    f.next_command();
    try_run_pkg(&f, &["stage-update", "pkg"]).expect("and it can be staged");
    f.next_command();
    let err = try_run_pkg(&f, &["upgrade", "--dry-run", "pkg", "foo"]).expect_err("not a self-upgrade").to_string();
    assert!(err.contains("nothing was changed"), "{err}");
}

#[test]
fn a_pkg_published_in_a_newer_schema_cannot_upgrade_itself() {
    let _g = env_lock();
    let f = self_upgrade_fixture(true);
    f.cold_cache("self-stuck");
    f.next_command();
    let err = try_run_pkg(&f, &["upgrade", "--dry-run", "pkg"]).expect_err("refused").to_string();
    assert!(err.contains("pkg itself is published in manifest schema 9"), "{err}");
    assert!(err.contains("Install a newer pkg by hand"), "{err}");
}


/// Record `schema` on `name`'s pin, as repo-server does for a name whose
/// current manifests derive above schema 1.
fn add_pin_schema(f: &Fixture, name: &str, schema: u32) {
    let key = "metadata/provisional_pins.json";
    let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(f.repo_root.join(key)).unwrap()).unwrap();
    doc["pins"][name]["schema"] = schema.into();
    f.republish_target(key, &serde_json::to_vec(&doc).unwrap());
}

/// check-update reports what `pkg upgrade` can do. While a package needs a
/// newer pkg and none is published, that is nothing, in either tier. The
/// cheap tier reads only pin files, so the pin file's schema is what tells it.
#[test]
fn check_update_stops_in_both_tiers_while_a_package_needs_a_newer_pkg() {
    let _g = env_lock();
    let f = big_fixture();
    publish_v2_with_schema_9(&f, "pkg0001");
    f.cold_cache("check-update-stop");
    f.next_command();
    try_run_pkg(&f, &["check-update"]).expect("without the pin's schema the cheap tier cannot know");

    add_pin_schema(&f, "pkg0001", 9);
    for args in [&["check-update"][..], &["check-update", "--exact"]] {
        f.next_command();
        let err = try_run_pkg(&f, args).expect_err(&format!("{args:?} must stop")).to_string();
        for want in ["schema 9", "pkg0001", "nothing was changed", "No pkg that reads schema 9 is published yet"] {
            assert!(err.contains(want), "{args:?}: {want:?} missing: {err}");
        }
    }
}
