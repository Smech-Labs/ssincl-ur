//! dispatch-repo-mirror against a local destination directory: rsync treats a path and
//! a `host:path` alike, so this exercises the same five steps a push to the
//! real repo server takes.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const RETENTION: Duration = Duration::from_secs(3600);

use repo_server::mirror::{
    check_push_order, repo_identity, DeleteReport, FrozenChain, Mirror, MirrorError, Pushed,
};
use repo_server::Repo;
use common::{fresh_signer, pins, sha256_hex};

mod common;

fn publish(repo: &Repo, signer: &pkg_tuf::Signer, name: &str, version: &str) {
    // Beside the repo, not in it: the mirror would push it as content.
    let payload = format!("{name}-{version}");
    let dir = repo.root().parent().unwrap();
    let item = common::build_item(dir, name, "bin", version, payload.as_bytes());
    repo.publish_layer(&[item], Some(&pins(&[(name, version)])), Some(signer))
        .unwrap();
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Walk a chain from `timestamp_bytes` using only write-once names, verify it
/// against the repo's root, and return every file name it pins.
fn walk_chain(meta: &Path, timestamp_bytes: &[u8]) -> Vec<String> {
    let json = |b: &[u8]| serde_json::from_slice::<serde_json::Value>(b).unwrap();
    let ts = json(timestamp_bytes);
    let snap_v = ts["signed"]["meta"]["snapshot.json"]["version"]
        .as_u64()
        .unwrap();
    let snap_name = format!("{snap_v}.snapshot.json");
    let snapshot_bytes = read(&meta.join(&snap_name));
    let targets_v = json(&snapshot_bytes)["signed"]["meta"]["targets.json"]["version"]
        .as_u64()
        .unwrap();
    let targets_name = format!("{targets_v}.targets.json");
    let targets_bytes = read(&meta.join(&targets_name));

    let root = pkg_tuf::verify_root(&read(&meta.join("1.root.json")), None).unwrap();
    let verified =
        pkg_tuf::verify_chain(&root, timestamp_bytes, &snapshot_bytes, &targets_bytes).unwrap();

    let mut names = vec![snap_name, targets_name];
    for (key, tf) in &verified.targets.targets {
        let Some(base) = key.strip_prefix("metadata/") else {
            continue;
        };
        let sha = &tf.hashes["sha256"];
        let name = format!("{sha}.{base}");
        assert_eq!(&sha256_hex(&read(&meta.join(&name))), sha, "{name}");
        names.push(name);
    }
    names
}

struct Fixture {
    _tmp: tempfile::TempDir,
    src: PathBuf,
    dst: PathBuf,
    repo: Repo,
    signer: pkg_tuf::Signer,
    mirror: Mirror,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst/Common");
    std::fs::create_dir_all(&src).unwrap();
    let repo = Repo::open(&src).unwrap();
    let mirror = Mirror {
        src: src.clone(),
        dst: dst.display().to_string(),
        rsh: None,
        state_dir: tmp.path().join("state"),
        retention: RETENTION,
        streams: 4,
        deadline: None,
        log: false,
    };
    Fixture {
        _tmp: tmp,
        src,
        dst,
        repo,
        signer: fresh_signer(),
        mirror,
    }
}

impl Fixture {
    fn dst_timestamp(&self) -> Vec<u8> {
        read(&self.dst.join("metadata/timestamp.json"))
    }

    /// What a client of the destination sees: the chain its timestamp pins,
    /// verified, and every current manifest and payload present.
    fn dst_serves_its_chain(&self) -> Vec<String> {
        let meta = self.dst.join("metadata");
        let names = walk_chain(&meta, &self.dst_timestamp());
        let targets = names.iter().find(|n| n.ends_with(".targets.json")).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&read(&meta.join(targets))).unwrap();
        for key in doc["signed"]["targets"].as_object().unwrap().keys() {
            if key.starts_with("pkgs/") {
                let m = pkg_format::parse(&read(&self.dst.join(key))).unwrap();
                let s = &m.payload.sha256;
                assert!(self.dst.join(format!("data/{}/{}/{s}", &s[..2], &s[2..4])).exists());
            }
        }
        names
    }
}

#[test]
fn a_first_push_serves_a_verifying_chain() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let (chain, _) = flipped(f.mirror.run(false).unwrap());

    f.dst_serves_its_chain();
    assert_eq!(f.dst_timestamp(), read(&f.src.join("metadata/timestamp.json")));
    assert!(chain.timestamp_version > 0);
    // Legacy names carry the pushed chain's bytes, for clients that predate it.
    let meta = f.dst.join("metadata");
    let names = walk_chain(&meta, &f.dst_timestamp());
    let v = names.iter().find(|n| n.ends_with(".targets.json")).unwrap();
    assert_eq!(read(&meta.join(v)), read(&meta.join("targets.json")));
    assert!(!f.dst.join(".repo.lock").exists());
}

#[test]
fn a_second_push_flips_and_keeps_the_previous_chain_readable() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());
    let before = f.dst_timestamp();
    let old = f.dst_serves_its_chain();

    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    flipped(f.mirror.run(false).unwrap());
    assert_ne!(f.dst_timestamp(), before);
    f.dst_serves_its_chain();
    assert_eq!(walk_chain(&f.dst.join("metadata"), &before), old);
}

#[test]
fn a_destination_missing_a_payload_is_not_flipped() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());
    let before = f.dst_timestamp();

    publish(&f.repo, &f.signer, "xz", "5.6");
    let chain = f.mirror.freeze(&f.mirror.lock().unwrap()).unwrap();
    f.mirror.push_content(&chain, false).unwrap();
    let blob = chain.content.iter().find(|p| p.starts_with("data/")).unwrap();
    let lost = chain
        .content
        .iter()
        .filter(|p| p.starts_with("data/"))
        .find(|p| !walk_chain(&f.dst.join("metadata"), &before).contains(p))
        .unwrap_or(blob);
    std::fs::remove_file(f.dst.join(lost)).unwrap();

    match f.mirror.verify(&chain) {
        Err(MirrorError::Verify(d)) => assert!(d.contains(lost), "{d:?}"),
        other => panic!("expected a verify refusal, got {other:?}"),
    }
    assert_eq!(f.dst_timestamp(), before, "verify failed, so no flip");

    // The next push repairs the destination and goes through.
    flipped(f.mirror.run(false).unwrap());
    f.dst_serves_its_chain();
}

#[test]
fn a_tampered_destination_metadata_file_is_caught_by_checksum() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let chain = f.mirror.freeze(&f.mirror.lock().unwrap()).unwrap();
    f.mirror.push_content(&chain, false).unwrap();
    let name = chain.write_once.iter().find(|n| n.ends_with(".targets.json")).unwrap();
    let path = f.dst.join("metadata").join(name);
    let mtime = filetime::FileTime::from_last_modification_time(&std::fs::metadata(&path).unwrap());
    let mut bytes = read(&path);
    let last = bytes.len() - 2;
    bytes[last] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    // Same size and mtime, so rsync's quick check sees nothing; only the
    // checksum pass can catch it.
    filetime::set_file_mtime(&path, mtime).unwrap();
    let err = f.mirror.verify(&chain).unwrap_err();
    assert!(matches!(err, MirrorError::Verify(_)), "{err}");
}

#[test]
fn deletions_wait_out_the_retention_window() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    flipped(f.mirror.run(false).unwrap());
    let retracted = "pkgs/zlib/bin/1.3/1/x86_64/pkg-meta";
    assert!(f.dst.join(retracted).exists());

    f.repo
        .retract_package_nvra(&f.signer, "zlib", "1.3", 1, "x86_64")
        .unwrap();
    let (chain, report) = flipped(f.mirror.run(false).unwrap());
    assert!(f.dst.join(retracted).exists(), "deleted inside the window");
    assert!(report.pending >= 1);

    let later = SystemTime::now() + RETENTION + Duration::from_secs(1);
    let report = f.mirror.delete(&chain, later, false).unwrap();
    assert!(report.deleted.iter().any(|p| p == retracted), "{report:?}");
    assert!(!f.dst.join(retracted).exists());
    f.dst_serves_its_chain();
}

#[test]
fn a_chain_the_source_pruned_stays_on_the_destination_for_the_window() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());
    let first = f.dst_timestamp();
    let first_chain = walk_chain(&f.dst.join("metadata"), &first);

    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    // As the source's own pruning would, an hour after the roll.
    let current = walk_chain(&f.src.join("metadata"), &read(&f.src.join("metadata/timestamp.json")));
    for name in first_chain.iter().filter(|n| !current.contains(n)) {
        std::fs::remove_file(f.src.join("metadata").join(name)).unwrap();
    }
    let (chain, report) = flipped(f.mirror.run(false).unwrap());
    assert_eq!(walk_chain(&f.dst.join("metadata"), &first), first_chain);
    assert!(report.pending >= 1);

    let later = SystemTime::now() + RETENTION + Duration::from_secs(1);
    f.mirror.delete(&chain, later, false).unwrap();
    for name in first_chain.iter().filter(|n| !current.contains(n)) {
        assert!(!f.dst.join("metadata").join(name).exists(), "{name}");
    }
    f.dst_serves_its_chain();
}

#[test]
fn a_repo_without_write_once_names_is_refused() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let ts = read(&f.src.join("metadata/timestamp.json"));
    for name in walk_chain(&f.src.join("metadata"), &ts) {
        std::fs::remove_file(f.src.join("metadata").join(name)).unwrap();
    }
    let err = f.mirror.run(false).unwrap_err();
    assert!(matches!(err, MirrorError::NotConsistent { .. }), "{err}");
    assert!(!f.dst.join("metadata/timestamp.json").exists());
}

#[test]
fn a_root_file_declaring_another_version_is_refused() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let path = f.src.join("metadata/1.root.json");
    let mut root = pkg_tuf::Signed::<pkg_tuf::Root>::parse(&read(&path)).unwrap().signed;
    root.version = 5;
    std::fs::write(&path, f.signer.sign_role(root).unwrap().to_json_bytes().unwrap()).unwrap();

    let err = f.mirror.run(false).unwrap_err();
    assert!(
        matches!(&err, MirrorError::Chain(m) if m.contains("1.root.json declares version 5")),
        "{err}"
    );
    assert!(!f.dst.join("metadata/timestamp.json").exists());
}

#[test]
fn a_dry_run_writes_nothing() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let chain = f.mirror.freeze(&f.mirror.lock().unwrap()).unwrap();
    let sent = f.mirror.push_content(&chain, true).unwrap();
    assert!(sent > 0);
    f.mirror.delete(&chain, SystemTime::now(), true).unwrap();
    assert!(!f.dst.exists());
    assert_eq!(f.mirror.push_content(&chain, false).unwrap(), sent, "the dry run miscounted");
}

fn flipped(p: Pushed) -> (FrozenChain, DeleteReport) {
    match p {
        Pushed::Flipped { chain, report } => (chain, report),
        Pushed::Unchanged => panic!("expected a flip, the push was skipped"),
    }
}

#[test]
fn an_unrolled_repo_is_skipped_until_forced() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());

    // Nothing rolled: the scheduled run does not touch the destination, so
    // it cannot notice a payload that went missing there either.
    let chain = f.mirror.freeze(&f.mirror.lock().unwrap()).unwrap();
    let blob = chain.content.iter().find(|p| p.starts_with("data/")).unwrap();
    std::fs::remove_file(f.dst.join(blob)).unwrap();
    assert!(matches!(f.mirror.run(false).unwrap(), Pushed::Unchanged));
    assert!(!f.dst.join(blob).exists());

    // --force walks everything and repairs it.
    flipped(f.mirror.run(true).unwrap());
    assert!(f.dst.join(blob).exists());

    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    flipped(f.mirror.run(false).unwrap());
    f.dst_serves_its_chain();
}

#[test]
fn a_quiet_repo_still_gets_its_due_deletions() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());
    let first = walk_chain(&f.dst.join("metadata"), &f.dst_timestamp());
    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    let current = walk_chain(&f.src.join("metadata"), &read(&f.src.join("metadata/timestamp.json")));
    let dropped: Vec<_> = first.iter().filter(|n| !current.contains(n)).collect();
    for name in &dropped {
        std::fs::remove_file(f.src.join("metadata").join(name)).unwrap();
    }
    let (_, report) = flipped(f.mirror.run(false).unwrap());
    assert!(report.pending >= dropped.len());
    assert!(matches!(f.mirror.run(false).unwrap(), Pushed::Unchanged));

    // Same repo, nothing rolled, but the window has passed.
    let later = Mirror {
        retention: Duration::ZERO,
        ..f.mirror.clone()
    };
    let (_, report) = flipped(later.run(false).unwrap());
    assert!(report.deleted.len() >= dropped.len(), "{report:?}");
    for name in &dropped {
        assert!(!f.dst.join("metadata").join(name).exists(), "{name}");
    }
    f.dst_serves_its_chain();
}

// An interrupted push leaves rsync's partial-dir behind. The source never has
// one, so the ledger reaps it once the window passes; a clean push leaves none.
#[test]
fn the_metadata_seed_holds_the_newest_bytes_and_outlives_the_window() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());
    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    let (chain, _) = flipped(f.mirror.run(false).unwrap());

    let seed = f.dst.join("metadata/.seed");
    assert_eq!(read(&seed.join("targets.json")), read(&f.dst.join("metadata/targets.json")));
    assert!(!seed.join("timestamp.json").exists());

    let later = SystemTime::now() + RETENTION + Duration::from_secs(1);
    let report = f.mirror.delete(&chain, later, false).unwrap();
    assert!(!report.deleted.iter().any(|p| p.contains(".seed")), "{report:?}");
    assert!(seed.join("targets.json").exists());
    f.dst_serves_its_chain();
}

#[test]
fn a_stale_partial_dir_on_the_destination_is_reaped() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let (chain, _) = flipped(f.mirror.run(false).unwrap());
    let blob = chain.content.iter().find(|p| p.starts_with("data/")).unwrap();
    let shard = f.dst.join(blob).parent().unwrap().to_path_buf();
    assert!(!shard.join(".rsync-partial").exists(), "a clean push leaves no partial dir");

    let stale = shard.join(".rsync-partial/half-sent");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, b"interrupted").unwrap();
    let (chain, report) = flipped(f.mirror.run(true).unwrap());
    assert!(stale.exists(), "reaped inside the window");
    assert!(report.pending >= 1);

    let later = SystemTime::now() + RETENTION + Duration::from_secs(1);
    f.mirror.delete(&chain, later, false).unwrap();
    assert!(!stale.exists());
    f.dst_serves_its_chain();
}

/// zlib/bin plus zlib/debug, the debug payload big enough to tell apart.
fn publish_with_debug(f: &Fixture) -> (String, String) {
    let dir = f.repo.root().parent().unwrap();
    let bin = common::build_item(dir, "zlib", "bin", "1.3", b"zlib-1.3");
    let debug = common::build_item(dir, "zlib", "debug", "1.3", &[7u8; 4096]);
    f.repo
        .publish_layer(&[bin, debug], Some(&pins(&[("zlib", "1.3")])), Some(&f.signer))
        .unwrap();
    let blob = |b: &[u8]| {
        let s = sha256_hex(b);
        format!("data/{}/{}/{s}", &s[..2], &s[2..4])
    };
    (blob(b"zlib-1.3"), blob(&[7u8; 4096]))
}

#[test]
fn a_debug_payload_waits_for_the_deferred_pass() {
    let f = fixture();
    let (bin, debug) = publish_with_debug(&f);
    let (chain, _) = flipped(f.mirror.run(false).unwrap());
    assert!(chain.deferred.contains(&debug), "{:?}", chain.deferred);
    assert!(!chain.deferred.contains(&bin));
    // Flipped without it: the manifest is served, the payload is not yet.
    assert!(f.dst.join(&bin).exists());
    assert!(!f.dst.join(&debug).exists());
    assert!(f.dst.join("pkgs/zlib/debug/1.3/1/x86_64/pkg-meta").exists());

    let r = f.mirror.send_deferred().unwrap();
    assert_eq!((r.sent, r.owed, r.out_of_time), (1, 0, false));
    assert!(f.dst.join(&debug).exists());
    f.dst_serves_its_chain();
    assert_eq!(f.mirror.send_deferred().unwrap().sent, 0, "nothing owed twice");
}

#[test]
fn a_spent_budget_flips_nothing_and_keeps_the_debt() {
    let f = fixture();
    let (_, debug) = publish_with_debug(&f);
    let spent = Mirror {
        deadline: Some(std::time::Instant::now()),
        ..f.mirror.clone()
    };
    assert!(matches!(spent.run(false), Err(MirrorError::OutOfTime)));
    assert!(!f.dst.join("metadata/timestamp.json").exists(), "no flip on a cut push");

    flipped(f.mirror.run(false).unwrap());
    let r = spent.send_deferred().unwrap();
    assert_eq!((r.sent, r.owed, r.out_of_time), (0, 1, true));
    assert!(!f.dst.join(&debug).exists());
    assert_eq!(f.mirror.send_deferred().unwrap().sent, 1);
}

// The partial copy of a payload still owed is progress, not litter.
#[test]
fn a_deferred_payloads_partial_outlives_the_window() {
    let f = fixture();
    let (_, debug) = publish_with_debug(&f);
    let (chain, _) = flipped(f.mirror.run(false).unwrap());
    let (dir, name) = debug.rsplit_once('/').unwrap();
    let partial = f.dst.join(dir).join(".rsync-partial").join(name);
    std::fs::create_dir_all(partial.parent().unwrap()).unwrap();
    std::fs::write(&partial, b"half").unwrap();
    let later = SystemTime::now() + RETENTION + Duration::from_secs(1);
    f.mirror.delete(&chain, later, false).unwrap();
    f.mirror.delete(&chain, later + RETENTION + RETENTION, false).unwrap();
    assert!(partial.exists());
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        out.push(p.clone());
        if p.is_dir() {
            walk(&p, out);
        }
    }
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn set_mode(p: &Path, m: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

// The source tree is private to the dispatcher; the destination is served by
// a web server running as someone else, so modes are set, never copied.
#[test]
fn the_destination_is_world_readable_whatever_the_source_modes() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let mut src = Vec::new();
    walk(&f.src, &mut src);
    for p in &src {
        set_mode(p, if p.is_dir() { 0o700 } else { 0o600 });
    }
    flipped(f.mirror.run(false).unwrap());

    let check = |f: &Fixture| {
        let mut dst = vec![f.dst.clone()];
        walk(&f.dst, &mut dst);
        for p in &dst {
            let want = if p.is_dir() { 0o755 } else { 0o644 };
            assert_eq!(mode(p), want, "{}", p.display());
        }
    };
    check(&f);

    // Files already on the destination with the wrong mode are corrected.
    let blob = f.dst.join(f.mirror.freeze(&f.mirror.lock().unwrap()).unwrap().content.iter().find(|p| p.starts_with("data/")).unwrap());
    set_mode(&blob, 0o600);
    set_mode(blob.parent().unwrap(), 0o700);
    flipped(f.mirror.run(true).unwrap());
    check(&f);
}

#[test]
fn one_stream_and_many_streams_leave_the_same_destination() {
    let one = fixture();
    let many = fixture();
    for (f, n) in [(&one, 1), (&many, 7)] {
        for (name, v) in [("zlib", "1.3"), ("xz", "5.6"), ("bzip2", "1.0.8"), ("zstd", "1.5.7")] {
            publish(&f.repo, &f.signer, name, v);
        }
        let m = Mirror {
            streams: n,
            deadline: None,
            ..f.mirror.clone()
        };
        flipped(m.run(false).unwrap());
        f.dst_serves_its_chain();
    }
    let listing = |f: &Fixture| {
        let mut all = Vec::new();
        walk(&f.dst, &mut all);
        let mut rel: Vec<_> = all
            .iter()
            .filter(|p| !p.starts_with(f.dst.join("metadata")))
            .map(|p| p.strip_prefix(&f.dst).unwrap().to_path_buf())
            .collect();
        rel.sort();
        rel
    };
    // Payload paths are content addresses; pkg-meta paths are identities. Both
    // match across the two runs even though the signing keys differ.
    let one_paths = listing(&one);
    assert_eq!(
        one_paths.iter().filter(|p| p.starts_with("data")).count(),
        listing(&many).iter().filter(|p| p.starts_with("data")).count()
    );
    assert_eq!(
        one_paths.iter().filter(|p| p.starts_with("pkgs")).collect::<Vec<_>>(),
        listing(&many).iter().filter(|p| p.starts_with("pkgs")).collect::<Vec<_>>()
    );
}

// The plan drives the work, so a destination that is already current costs
// the plan pass and nothing else. This is every timer tick on a repo that
// rolled only its metadata.
#[test]
fn a_current_destination_sends_no_content_at_all() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    flipped(f.mirror.run(false).unwrap());

    let chain = f.mirror.freeze(&f.mirror.lock().unwrap()).unwrap();
    assert_eq!(f.mirror.push_content(&chain, false).unwrap(), 0, "resent content");
    // And a mode broken on the destination is still work the plan finds.
    let blob = chain.content.iter().find(|p| p.starts_with("data/")).unwrap();
    set_mode(&f.dst.join(blob), 0o600);
    assert_eq!(f.mirror.push_content(&chain, false).unwrap(), 1);
    assert_eq!(mode(&f.dst.join(blob)), 0o644);
}

// Not an assertion on the words, only that a push narrates itself: the log is
// what an operator reads while one runs for hours.
#[test]
fn a_push_reports_each_step() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let loud = Mirror {
        log: true,
        ..f.mirror.clone()
    };
    flipped(loud.run(false).unwrap());
    assert!(matches!(loud.run(false).unwrap(), Pushed::Unchanged));
}

// A dry run restages <key>.staging, which a running push reads until its flip,
// so it has to wait for the push lock rather than restage under the push.
#[test]
fn a_dry_run_waits_for_a_push_in_flight() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let base = f.dst.parent().unwrap();
    let held = f.mirror.lock().unwrap();

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_dispatch-repo-mirror"))
        .arg("--dry-run")
        .arg("--state-dir")
        .arg(&f.mirror.state_dir)
        .arg(base)
        .arg(format!("{}=Common", f.src.display()))
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let still_waiting = child.try_wait().unwrap().is_none();
    let staged = std::fs::read_dir(&f.mirror.state_dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".staging"));
    drop(held);
    let status = child.wait().unwrap();

    assert!(still_waiting, "the dry run did not wait for the lock");
    assert!(!staged, "the dry run restaged under a held lock");
    assert!(status.success());
}

#[test]
fn a_lock_it_cannot_create_says_why_once() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    std::fs::create_dir_all(&f.mirror.state_dir).unwrap();
    std::fs::set_permissions(&f.mirror.state_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let err = f.mirror.lock().err().expect("a read-only state dir");
    std::fs::set_permissions(&f.mirror.state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let MirrorError::Io { path, source } = &err else {
        panic!("{err}");
    };
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    let shown = err.to_string();
    assert_eq!(shown.matches(&*path.display().to_string()).count(), 1, "{shown}");
}

// The push-order check is only as good as the identity it is handed; read it
// from what the publisher really writes.
#[test]
fn push_order_refuses_a_consumer_ahead_of_what_it_consumes() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = fresh_signer();
    let mut roots = Vec::new();
    for (dir, name, consumes) in [("c", "Common", vec!["Base".to_string()]), ("b", "Base", vec![])] {
        let root = tmp.path().join(dir);
        std::fs::create_dir(&root).unwrap();
        let mut p = pins(&[("zlib", "1.3")]);
        p.name = Some(name.into());
        p.consumes = Some(consumes);
        Repo::open(&root)
            .unwrap()
            .publish_layer(&[], Some(&p), Some(&signer))
            .unwrap();
        roots.push(root);
    }

    let ids: Vec<_> = roots.iter().map(|r| repo_identity(r)).collect();
    assert_eq!(ids[0], ("Common".to_string(), vec!["Base".to_string()]));
    assert_eq!(ids[1], ("Base".to_string(), vec![]));
    let err = check_push_order(&ids).unwrap_err();
    assert!(matches!(err, MirrorError::Order(_)), "{err}");
    check_push_order(&[ids[1].clone(), ids[0].clone()]).unwrap();
}

#[test]
fn repo_identity_falls_back_to_the_directory_and_prefers_pins_json() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Extra");
    std::fs::create_dir_all(root.join("metadata")).unwrap();
    assert_eq!(repo_identity(&root), ("Extra".to_string(), vec![]));

    let provisional = root.join("metadata/provisional_pins.json");
    std::fs::write(&provisional, br#"{"name":"","consumes":["Base"]}"#).unwrap();
    assert_eq!(repo_identity(&root), ("Extra".to_string(), vec!["Base".to_string()]));

    std::fs::write(root.join("metadata/pins.json"), br#"{"name":"Release","consumes":[]}"#).unwrap();
    assert_eq!(repo_identity(&root), ("Release".to_string(), vec![]));
}

/// A source whose metadata went back -- restored from a backup, say -- rolls
/// versions the destination already served with other bytes. Every client
/// that saw the first refuses the second, so the push must not flip it.
#[test]
fn a_flip_to_a_version_already_served_is_refused() {
    let f = fixture();
    publish(&f.repo, &f.signer, "zlib", "1.3");
    let (chain, _) = flipped(f.mirror.run(false).unwrap());
    let served = f.dst_timestamp();
    let pushed = std::fs::read_dir(&f.mirror.state_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "pushed"))
        .unwrap();
    let record = std::fs::read_to_string(&pushed).unwrap();
    assert_eq!(record.lines().nth(1), Some(chain.timestamp_version.to_string().as_str()));
    std::fs::write(&pushed, format!("elsewhere\n{}\n", chain.timestamp_version + 5)).unwrap();

    publish(&f.repo, &f.signer, "zlib", "1.3.1");
    let err = f.mirror.run(false).unwrap_err();
    assert!(matches!(err, MirrorError::Backwards { .. }), "{err}");
    assert_eq!(f.dst_timestamp(), served, "the destination must keep serving what it had");
}
