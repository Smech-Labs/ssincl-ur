//! What the on-disk index cache promises: a hit is the same index the parse
//! would have produced, and every way the input can change is a miss.

mod support;

use std::path::{Path, PathBuf};

use pkg_cli::common::index_cache;
use support::{env_lock, set_cache_home};
use pkg_cli::common::repo::{self, Facet};
use pkg_format::{
    Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
};

/// Comfortably over `index_cache::MIN_MANIFESTS`, so the fixture is in the
/// regime the cache exists for.
fn population() -> usize {
    index_cache::MIN_MANIFESTS + 8
}

fn manifest(i: usize) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: format!("pkg{i:04}"),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: format!("{i:064x}"),
            size: i as u64,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn meta_path(root: &Path, m: &Manifest) -> PathBuf {
    root.join("pkgs")
        .join(&m.package.name)
        .join(&m.package.subpkg)
        .join(&m.package.version)
        .join(m.package.release.to_string())
        .join(&m.package.arch)
        .join("pkg-meta")
}

/// A published-shaped repo: canonical `pkgs/` tree, a pin per name, and a
/// `targets.json` standing in for the signed pointer (the pins tier never
/// parses it -- only the cache key reads its bytes).
fn repo_fixture(dir: &Path) -> Vec<Manifest> {
    let manifests: Vec<Manifest> = (0..population()).map(manifest).collect();
    let mut pins = String::from("{\"pins\":{");
    for (n, m) in manifests.iter().enumerate() {
        let p = meta_path(dir, m);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, pkg_format::canonical_bytes(m)).unwrap();
        if n > 0 {
            pins.push(',');
        }
        pins.push_str(&format!(
            "\"{}\":{{\"version\":\"1.0.0\",\"release\":1}}",
            m.package.name
        ));
    }
    pins.push_str("}}");
    let meta = dir.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    std::fs::write(meta.join("pins.json"), pins).unwrap();
    write_targets(dir, "v1");
    manifests
}

/// Stand-in pointer. Its *bytes* are what the key folds in, so a rewrite is
/// what a publish looks like from the cache's point of view.
fn write_targets(dir: &Path, marker: &str) {
    std::fs::write(
        dir.join("metadata").join("targets.json"),
        format!("{{\"signed\":{{\"targets\":{{}},\"marker\":\"{marker}\"}}}}"),
    )
    .unwrap();
}

fn entries(cache_home: &Path) -> Vec<PathBuf> {
    let dir = cache_home.join("pkg/index");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .collect();
    out.sort();
    out
}

fn load(dir: &Path, facet: Facet) -> Vec<Manifest> {
    let idx = repo::load_current_tiered(dir, false, facet)
        .expect("load")
        .index;
    idx.manifests().cloned().collect()
}

struct Env {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    cache: PathBuf,
    _guard: std::sync::MutexGuard<'static, ()>,
}

fn env() -> (Env, Vec<Manifest>) {
    let guard = env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    std::fs::create_dir_all(&repo).unwrap();
    set_cache_home(&cache);
    let manifests = repo_fixture(&repo);
    (
        Env {
            _tmp: tmp,
            repo,
            cache,
            _guard: guard,
        },
        manifests,
    )
}

#[test]
fn a_second_build_comes_back_identical() {
    let (e, _) = env();
    let first = load(&e.repo, Facet::Resolve);
    assert_eq!(
        entries(&e.cache).len(),
        1,
        "the first build stores one entry"
    );
    let second = load(&e.repo, Facet::Resolve);
    assert_eq!(first, second);
    assert_eq!(first.len(), population());
}

/// The contract, stated as a test rather than left implicit: a hit does not
/// re-walk `pkgs/`, so a manifest removed without a metadata roll is still
/// reported. That is why the key is the repo's own pointer -- a published
/// repo rolls it, and a tree edited underneath pkg is not one.
#[test]
fn a_hit_does_not_re_walk_the_tree() {
    let (e, manifests) = env();
    assert_eq!(load(&e.repo, Facet::Resolve).len(), population());
    std::fs::remove_file(meta_path(&e.repo, &manifests[0])).unwrap();
    assert_eq!(
        load(&e.repo, Facet::Resolve).len(),
        population(),
        "unchanged metadata means the cached answer stands"
    );
    // Rolling the pointer is what a publish does, and it invalidates.
    write_targets(&e.repo, "v2");
    assert_eq!(load(&e.repo, Facet::Resolve).len(), population() - 1);
}

/// The targets.json tier (no pin file) caches the same way: a hit stands until
/// the pointer is rewritten, and a rewritten pointer is honoured exactly.
#[test]
fn the_targets_tier_is_cached_and_invalidated_by_its_pointer() {
    let (e, manifests) = env();
    std::fs::remove_file(e.repo.join("metadata/pins.json")).unwrap();
    let pointer = |keep: &[Manifest]| {
        let entries: Vec<String> = keep
            .iter()
            .map(|m| {
                let key = meta_path(Path::new(""), m).display().to_string();
                format!("\"{key}\":{{\"length\":0,\"hashes\":{{}}}}")
            })
            .collect();
        std::fs::write(
            e.repo.join("metadata/targets.json"),
            format!(
                "{{\"signed\":{{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":1,\
                 \"expires\":\"2099-01-01T00:00:00Z\",\"targets\":{{{}}}}},\"signatures\":[]}}",
                entries.join(",")
            ),
        )
        .unwrap();
    };
    pointer(&manifests);
    assert_eq!(load(&e.repo, Facet::Resolve).len(), population());
    assert_eq!(entries(&e.cache).len(), 1);
    std::fs::remove_file(meta_path(&e.repo, &manifests[0])).unwrap();
    assert_eq!(load(&e.repo, Facet::Resolve).len(), population(), "the hit re-walked the tree");

    pointer(&manifests[1..]);
    assert_eq!(load(&e.repo, Facet::Resolve).len(), population() - 1);
}

/// A roll must not leave the previous 21 MiB entry behind: the slot is one
/// per repo per pointer tier per facet, and a rebuild overwrites it.
#[test]
fn a_roll_reuses_the_slot_rather_than_orphaning_it() {
    let (e, _) = env();
    load(&e.repo, Facet::Resolve);
    let before = entries(&e.cache);
    assert_eq!(before.len(), 1);
    for marker in ["v2", "v3", "v4"] {
        write_targets(&e.repo, marker);
        load(&e.repo, Facet::Resolve);
    }
    assert_eq!(entries(&e.cache), before, "same slot, rewritten");
}

/// The point of the reuse tokens: after a roll, a manifest whose file did not
/// change is taken from the entry rather than re-read. Proven by making the
/// file unreadable while leaving its length and mtime -- its token -- intact.
/// A rebuild that re-parsed it would fail; one that reused it cannot notice.
#[test]
fn a_roll_reparses_only_what_moved() {
    let (e, manifests) = env();
    let want = load(&e.repo, Facet::Resolve);

    let victim = meta_path(&e.repo, &manifests[0]);
    let good = std::fs::read(&victim).unwrap();
    let stat = std::fs::metadata(&victim).unwrap();
    std::fs::write(&victim, vec![b'!'; good.len()]).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&victim)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(stat.modified().unwrap()))
        .unwrap();

    // Roll the pointer so the exact key moves and the incremental path runs.
    write_targets(&e.repo, "v2");
    assert_eq!(
        load(&e.repo, Facet::Resolve),
        want,
        "an unmoved manifest is reused, not re-read"
    );

    // And a manifest whose file really did change IS re-read: restoring the
    // bytes changes the length back and the mtime forward.
    std::fs::write(&victim, &good).unwrap();
    write_targets(&e.repo, "v3");
    assert_eq!(load(&e.repo, Facet::Resolve), want);
}

/// A manifest that moved must come back with its new content, not the cached
/// one -- the reuse token has to be sensitive to the edit.
#[test]
fn a_changed_manifest_is_re_read() {
    let (e, manifests) = env();
    load(&e.repo, Facet::Resolve);

    let mut edited = manifests[0].clone();
    edited.package.version = "2.0.0".into();
    let old = meta_path(&e.repo, &manifests[0]);
    std::fs::write(&old, pkg_format::canonical_bytes(&edited)).unwrap();
    // The pin still names 1.0.0, and the path still says 1.0.0, so the
    // selection is unchanged -- only the bytes moved.
    write_targets(&e.repo, "v2");

    let got = load(&e.repo, Facet::Resolve);
    assert!(
        got.iter().any(|m| m.package.version == "2.0.0"),
        "the edited manifest was served from cache"
    );
}

#[test]
fn rewriting_the_pin_file_invalidates() {
    let (e, _) = env();
    let first = load(&e.repo, Facet::Resolve);
    assert_eq!(first.len(), population());
    let pins = e.repo.join("metadata/pins.json");
    // Drop one name from the pin set entirely.
    let text = std::fs::read_to_string(&pins).unwrap();
    let cut = text.replacen(
        &format!(",\"{}\":{{\"version\":\"1.0.0\",\"release\":1}}", "pkg0001"),
        "",
        1,
    );
    assert_ne!(cut, text, "the fixture should name pkg0001");
    std::fs::write(&pins, cut).unwrap();
    assert_eq!(
        load(&e.repo, Facet::Resolve).len(),
        population() - 1,
        "a different pin set is a different answer"
    );
}

#[test]
fn the_facet_is_part_of_the_key() {
    let (e, _) = env();
    load(&e.repo, Facet::Resolve);
    load(&e.repo, Facet::Full);
    assert_eq!(
        entries(&e.cache).len(),
        2,
        "a head index must not answer for a full one"
    );
}

/// A repo with no signed pointer is a tree somebody edits, so it is re-walked
/// every time rather than keyed on something weaker.
#[test]
fn a_repo_without_targets_json_is_never_cached() {
    let (e, _) = env();
    std::fs::remove_file(e.repo.join("metadata/targets.json")).unwrap();
    load(&e.repo, Facet::Resolve);
    assert!(entries(&e.cache).is_empty());
}

#[test]
fn a_corrupt_entry_is_dropped_and_rebuilt() {
    let (e, _) = env();
    let want = load(&e.repo, Facet::Resolve);
    let entry = entries(&e.cache).remove(0);

    // Flip a byte inside the body. The framing still decodes; the body digest
    // is what refuses it.
    let mut bytes = std::fs::read(&entry).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    std::fs::write(&entry, &bytes).unwrap();

    assert_eq!(
        load(&e.repo, Facet::Resolve),
        want,
        "a bad entry rebuilds, it does not lie"
    );
    let rewritten = std::fs::read(&entry).unwrap();
    assert_ne!(rewritten, bytes, "and the bad entry is replaced");
}

#[test]
fn a_truncated_entry_is_dropped_and_rebuilt() {
    let (e, _) = env();
    let want = load(&e.repo, Facet::Resolve);
    let entry = entries(&e.cache).remove(0);
    let bytes = std::fs::read(&entry).unwrap();
    std::fs::write(&entry, &bytes[..bytes.len() / 2]).unwrap();
    assert_eq!(load(&e.repo, Facet::Resolve), want);
}

#[test]
fn an_unwritable_cache_is_slower_not_broken() {
    let (e, _) = env();
    let dir = e.cache.join("pkg/index");
    std::fs::create_dir_all(&dir).unwrap();
    let mut perms = std::fs::metadata(&dir).unwrap().permissions();
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o500);
    }
    std::fs::set_permissions(&dir, perms).unwrap();
    assert_eq!(load(&e.repo, Facet::Resolve).len(), population());
    assert!(entries(&e.cache).is_empty());
}

/// Set `path`'s mtime `age` into the past.
fn age(path: &Path, age: std::time::Duration) {
    let when = std::time::SystemTime::now() - age;
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(when))
        .unwrap();
}

const DAY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Nothing else collects this directory: whoever runs `pkg` writes an entry,
/// so whoever runs `pkg` has to drop the dead ones. An entry is ~20 MiB, so a
/// sweep that never fires is a cache that grows without bound.
///
/// The dead entry is a slot nothing writes any more -- a repo that was
/// removed, or a facet no command asks for -- which is the only kind the TTL
/// can ever reach. A slot still in use is rewritten before the sweep looks.
#[test]
fn an_entry_past_the_ttl_is_swept() {
    let (e, _) = env();
    load(&e.repo, Facet::Resolve);
    let live = entries(&e.cache);
    assert_eq!(live.len(), 1);

    let dir = e.cache.join("pkg/index");
    let dead = dir.join("0000000000000000000000000000000000000000000000000000000000000000.idx");
    std::fs::write(&dead, b"stale\n").unwrap();
    age(&dead, 40 * DAY);
    // A file the sweep does not own, next to one it does.
    let keep = dir.join("notes.txt");
    std::fs::write(&keep, b"not an entry\n").unwrap();
    age(&keep, 40 * DAY);

    let stamp = dir.join(".last-prune");
    let _ = std::fs::remove_file(&stamp);
    write_targets(&e.repo, "v2");
    load(&e.repo, Facet::Resolve);

    assert!(!dead.exists(), "an entry past the TTL survived the sweep");
    assert!(
        keep.exists(),
        "the sweep deleted a file that is not an entry"
    );
    assert!(
        live[0].exists(),
        "the sweep deleted the entry this run just wrote"
    );
    assert!(
        stamp.exists(),
        "the sweep left no stamp, so it will run again immediately"
    );
}

#[test]
fn a_fresh_entry_survives_the_sweep() {
    let (e, _) = env();
    load(&e.repo, Facet::Resolve);
    let dir = e.cache.join("pkg/index");
    let recent = dir.join("1111111111111111111111111111111111111111111111111111111111111111.idx");
    std::fs::write(&recent, b"recent\n").unwrap();
    age(&recent, 2 * DAY);

    let _ = std::fs::remove_file(dir.join(".last-prune"));
    write_targets(&e.repo, "v2");
    load(&e.repo, Facet::Resolve);
    assert!(recent.exists(), "an entry inside the TTL was swept");
}

/// The sweep walks the directory, so it is rate-limited rather than run on
/// every store. A stamp younger than the interval means no walk at all.
#[test]
fn the_sweep_does_not_run_twice_in_a_day() {
    let (e, _) = env();
    load(&e.repo, Facet::Resolve);
    let dir = e.cache.join("pkg/index");
    let dead = dir.join("2222222222222222222222222222222222222222222222222222222222222222.idx");
    std::fs::write(&dead, b"stale\n").unwrap();
    age(&dead, 40 * DAY);

    let stamp = dir.join(".last-prune");
    // Hours old, so the interval being an interval -- and not merely a
    // non-zero number of seconds -- is what keeps the sweep from running.
    std::fs::write(&stamp, b"").unwrap();
    age(&stamp, std::time::Duration::from_secs(2 * 3600));

    write_targets(&e.repo, "v2");
    load(&e.repo, Facet::Resolve);
    assert!(dead.exists(), "the sweep ran again inside its own interval");
}
