//! The root/clerk split: a ceremony root installs and the chain re-signs
//! under it, public repos get real expiry, internal ones keep 2099, and the
//! heartbeat refreshes what a public repo needs.

mod common;

use std::path::Path;
use std::time::{Duration, SystemTime};

use common::{build_item, fresh_signer, pins};
use pkg_tuf::{RoleName, Root, Signed, Signer, Snapshot, Targets, Timestamp};
use repo_server::{Error, Freshness, RefreshKind, Repo, is_public, latest_trusted_root};

const FAR: &str = "2099-01-01T00:00:00Z";

fn publish(dir: &Path, repo: &Repo, signer: &Signer, name: &str, version: &str) {
    let item = build_item(dir, name, "bin", version, format!("{name}-{version}").as_bytes());
    repo.publish_layer(&[item], Some(&pins(&[(name, version)])), Some(signer))
        .unwrap();
}

fn meta(repo: &Repo) -> std::path::PathBuf {
    repo.root().join("metadata")
}

fn signed<T: pkg_tuf::Role>(path: &Path) -> T {
    Signed::<T>::parse(&std::fs::read(path).unwrap()).unwrap().signed
}

fn timestamp(repo: &Repo) -> Timestamp {
    signed(&meta(repo).join("timestamp.json"))
}

/// The chain a client reads, verified against the newest root and the clock.
fn client_accepts(repo: &Repo) -> Result<(), String> {
    let m = meta(repo);
    let root = latest_trusted_root(&m).map_err(|e| e.to_string())?;
    let ts = std::fs::read(m.join("timestamp.json")).unwrap();
    let t: Timestamp = signed(&m.join("timestamp.json"));
    let snap_name = format!("{}.snapshot.json", t.meta["snapshot.json"].version);
    let snap = std::fs::read(m.join(&snap_name)).unwrap();
    let s: Snapshot = signed(&m.join(&snap_name));
    let targets = std::fs::read(m.join(format!("{}.targets.json", s.meta["targets.json"].version))).unwrap();
    let v = pkg_tuf::verify_chain(&root, &ts, &snap, &targets).map_err(|e| e.to_string())?;
    let now = SystemTime::now();
    pkg_tuf::check_not_expired(&root, now).map_err(|e| e.to_string())?;
    pkg_tuf::check_not_expired(&v.timestamp, now).map_err(|e| e.to_string())?;
    pkg_tuf::check_not_expired(&v.snapshot, now).map_err(|e| e.to_string())?;
    pkg_tuf::check_not_expired(&v.targets, now).map_err(|e| e.to_string())
}

/// The ceremony's output: version N+1 with `root_key` as root and `clerk` for
/// the online roles, signed by the new root key and every key `also` names.
fn next_root(prev: &Root, root_key: &Signer, clerk: &Signer, also: &[&Signer]) -> Vec<u8> {
    let mut r = prev.clone();
    r.version += 1;
    r.expires = "2028-10-02T00:00:00Z".into();
    pkg_tuf::enroll(&mut r, RoleName::Root, root_key).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, clerk).unwrap();
    }
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        let keep = if role == RoleName::Root { root_key.keyid() } else { clerk.keyid() };
        let others: Vec<String> = r.roles[role.as_str()].keyids.iter().filter(|k| *k != keep).cloned().collect();
        for k in others {
            pkg_tuf::revoke(&mut r, role, &k).unwrap();
        }
    }
    let mut env = root_key.sign_role(r).unwrap();
    for s in also {
        env = s.cosign(env).unwrap();
    }
    env.to_json_bytes().unwrap()
}

fn within(expires: &str, ttl: Duration) -> bool {
    let t = pkg_tuf::parse_expires(expires).unwrap();
    let now = SystemTime::now();
    t > now + ttl - Duration::from_secs(120) && t <= now + ttl
}

/// An internal repo, as every repo is today: one online key in every role.
fn internal() -> (tempfile::TempDir, Repo, Signer) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let online = fresh_signer();
    publish(dir.path(), &repo, &online, "xz", "5.6");
    (dir, repo, online)
}

#[test]
fn an_internal_repo_keeps_its_far_future_expiry() {
    let (dir, repo, online) = internal();
    publish(dir.path(), &repo, &online, "zstd", "1.5");
    let t = timestamp(&repo);
    assert_eq!(t.expires, FAR);
    let r = repo.refresh(&online).unwrap();
    assert_eq!(r.kind, RefreshKind::Internal);
    assert_eq!(timestamp(&repo), t, "an internal refresh wrote something");
    assert!(!is_public(&latest_trusted_root(&meta(&repo)).unwrap(), &online));
}

#[test]
fn the_cutover_installs_the_root_and_re_signs_under_the_clerk() {
    let (dir, repo, online) = internal();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let v1 = latest_trusted_root(&meta(&repo)).unwrap();
    let before = timestamp(&repo).version;

    let v2 = next_root(&v1, &offline, &clerk, &[&online]);
    assert_eq!(repo.install_root(&v2, &clerk).unwrap(), 2);
    assert_eq!(std::fs::read(meta(&repo).join("2.root.json")).unwrap(), v2);
    let t = timestamp(&repo);
    assert_eq!(t.version, before + 1);
    let f = Freshness::default();
    assert!(within(&t.expires, f.timestamp_ttl), "{}", t.expires);
    let tg: Targets = signed(&meta(&repo).join("targets.json"));
    assert!(within(&tg.expires, f.metadata_ttl), "{}", tg.expires);
    client_accepts(&repo).unwrap();
    assert!(is_public(&latest_trusted_root(&meta(&repo)).unwrap(), &clerk));

    // The old key can no longer publish; the clerk can, with real expiry.
    let item = build_item(dir.path(), "lz4", "bin", "1.9", b"lz4");
    let e = repo.publish_layer(&[item], Some(&pins(&[("xz", "5.6"), ("lz4", "1.9")])), Some(&online)).unwrap_err();
    assert!(matches!(e, Error::SignerNotEnrolled { .. }), "{e}");
    publish(dir.path(), &repo, &clerk, "lz4", "1.9");
    assert!(within(&timestamp(&repo).expires, f.timestamp_ttl));
    client_accepts(&repo).unwrap();
}

#[test]
fn a_root_the_old_key_did_not_sign_is_refused_and_nothing_is_written() {
    let (_dir, repo, _online) = internal();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let v1 = latest_trusted_root(&meta(&repo)).unwrap();
    let before = std::fs::read(meta(&repo).join("timestamp.json")).unwrap();

    let unchained = next_root(&v1, &offline, &clerk, &[]);
    let e = repo.install_root(&unchained, &clerk).unwrap_err();
    assert!(matches!(e, Error::RootRefused { .. }), "{e}");
    assert!(!meta(&repo).join("2.root.json").exists());
    assert_eq!(std::fs::read(meta(&repo).join("timestamp.json")).unwrap(), before);
}

#[test]
fn a_skipped_version_or_an_unenrolled_signer_is_refused() {
    let (_dir, repo, online) = internal();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let v1 = latest_trusted_root(&meta(&repo)).unwrap();

    let mut skipped = Signed::<Root>::parse(&next_root(&v1, &offline, &clerk, &[])).unwrap().signed;
    skipped.version = 3;
    let env = online.cosign(offline.sign_role(skipped).unwrap()).unwrap();
    let e = repo.install_root(&env.to_json_bytes().unwrap(), &clerk).unwrap_err();
    assert!(matches!(e, Error::RootRefused { .. }), "{e}");

    let v2 = next_root(&v1, &offline, &clerk, &[&online]);
    let e = repo.install_root(&v2, &online).unwrap_err();
    assert!(matches!(e, Error::SignerNotEnrolled { .. }), "{e}");
    assert!(!meta(&repo).join("2.root.json").exists());

    repo.install_root(&v2, &clerk).unwrap();
    let e = repo.install_root(&v2, &clerk).unwrap_err();
    assert!(matches!(e, Error::RootRefused { .. }), "reinstalled: {e}");
}

#[test]
fn a_clerk_rotation_needs_only_the_offline_root() {
    let (_dir, repo, online) = internal();
    let (offline, c1, c2) = (fresh_signer(), fresh_signer(), fresh_signer());
    let v1 = latest_trusted_root(&meta(&repo)).unwrap();
    repo.install_root(&next_root(&v1, &offline, &c1, &[&online]), &c1).unwrap();
    let v2 = latest_trusted_root(&meta(&repo)).unwrap();
    assert_eq!(repo.install_root(&next_root(&v2, &offline, &c2, &[]), &c2).unwrap(), 3);
    client_accepts(&repo).unwrap();
    assert!(matches!(repo.refresh(&c1), Err(Error::SignerNotEnrolled { .. })));
    assert_eq!(repo.refresh(&c2).unwrap().kind, RefreshKind::Timestamp);
}

#[test]
fn a_new_public_repo_takes_a_ceremony_root_before_its_first_publish() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let mut v1 = Root::new(1, "2028-10-02T00:00:00Z".into());
    pkg_tuf::enroll(&mut v1, RoleName::Root, &offline).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut v1, role, &clerk).unwrap();
    }
    let bytes = offline.sign_role(v1).unwrap().to_json_bytes().unwrap();
    assert_eq!(repo.install_root(&bytes, &clerk).unwrap(), 1);
    publish(dir.path(), &repo, &clerk, "xz", "5.6");
    assert!(within(&timestamp(&repo).expires, Freshness::default().timestamp_ttl));
    client_accepts(&repo).unwrap();
}

#[test]
fn the_heartbeat_re_signs_the_timestamp_and_rolls_when_metadata_runs_low() {
    let (_dir, repo, online) = internal();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let v1 = latest_trusted_root(&meta(&repo)).unwrap();
    let short = Freshness {
        timestamp_ttl: Duration::from_secs(3600),
        metadata_ttl: Duration::from_secs(86_400),
    };
    let repo = repo.with_freshness(short);
    repo.install_root(&next_root(&v1, &offline, &clerk, &[&online]), &clerk).unwrap();
    let t0 = timestamp(&repo);
    let tg0: Targets = signed(&meta(&repo).join("targets.json"));

    let r = repo.refresh(&clerk).unwrap();
    assert_eq!(r.kind, RefreshKind::Timestamp);
    assert_eq!(r.root_expires, "2028-10-02T00:00:00Z");
    let t1 = timestamp(&repo);
    assert_eq!(t1.version, t0.version + 1);
    assert_eq!(t1.meta, t0.meta, "a timestamp refresh moved the snapshot pin");
    assert_eq!(r.timestamp_expires, t1.expires);
    assert!(within(&t1.expires, short.timestamp_ttl));
    client_accepts(&repo).unwrap();

    // A day of metadata TTL is under half of a year's: everything rolls.
    let repo = repo.with_freshness(Freshness::default());
    let r = repo.refresh(&clerk).unwrap();
    assert_eq!(r.kind, RefreshKind::Full);
    let tg1: Targets = signed(&meta(&repo).join("targets.json"));
    assert_eq!(tg1.version, tg0.version + 1);
    assert!(within(&tg1.expires, Freshness::default().metadata_ttl));
    assert_ne!(timestamp(&repo).meta, t1.meta);
    client_accepts(&repo).unwrap();
    assert_eq!(repo.refresh(&clerk).unwrap().kind, RefreshKind::Timestamp);
}

#[test]
fn a_refresh_by_a_stranger_is_refused() {
    let (_dir, repo, _online) = internal();
    assert!(matches!(repo.refresh(&fresh_signer()), Err(Error::SignerNotEnrolled { .. })));
}

#[test]
fn an_empty_repo_takes_version_1_only() {
    let dir = tempfile::tempdir().unwrap();
    let repo = Repo::open(dir.path()).unwrap();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let mut v2 = Root::new(2, "2028-10-02T00:00:00Z".into());
    pkg_tuf::enroll(&mut v2, RoleName::Root, &offline).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut v2, role, &clerk).unwrap();
    }
    let bytes = offline.sign_role(v2).unwrap().to_json_bytes().unwrap();
    let e = repo.install_root(&bytes, &clerk).unwrap_err().to_string();
    assert!(e.contains("declares version 2, the next is 1"), "{e}");
}

#[test]
fn a_heartbeat_that_cannot_read_the_pinned_chain_rolls_it() {
    let (_dir, repo, online) = internal();
    let (offline, clerk) = (fresh_signer(), fresh_signer());
    let v1 = latest_trusted_root(&meta(&repo)).unwrap();
    repo.install_root(&next_root(&v1, &offline, &clerk, &[&online]), &clerk).unwrap();
    let t = timestamp(&repo);
    let snap = meta(&repo).join(format!("{}.snapshot.json", t.meta["snapshot.json"].version));
    std::fs::remove_file(&snap).unwrap();
    assert_eq!(repo.refresh(&clerk).unwrap().kind, RefreshKind::Full);
    client_accepts(&repo).unwrap();
}
