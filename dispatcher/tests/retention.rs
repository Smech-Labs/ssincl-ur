//! The retention timer's pass: gc first, then plan and evict, refusing what
//! it must never touch. docs/components/dispatcher.md, "Repo retention".

mod common;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use dispatcher::{Config, RetentionConfig, RetentionRepoConfig, StageRepoPublisher};
use sha2::Digest;

const SEED: u8 = 11;

struct Fx {
    dir: tempfile::TempDir,
    root: PathBuf,
}

fn item(dir: &Path, name: &str, rel: u64) -> dispatcher::PublishItem {
    let payload = format!("{name}-{rel}-payload").into_bytes();
    let sha = hex::encode(sha2::Sha256::digest(&payload));
    let path = dir.join(format!("{name}-{rel}.pkg-data"));
    std::fs::write(&path, &payload).unwrap();
    let mut m: pkg_format::Manifest =
        pkg_format::parse(&common::manifest(name, "bin", "1.0", rel, b"f")).unwrap();
    m.payload.sha256 = sha.clone();
    m.payload.size = payload.len() as u64;
    dispatcher::PublishItem {
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path: path,
        artifact: dispatcher::ArtifactRef { sha256: sha, ..common::sample_artifact(name, "bin", "1.0", rel) },
    }
}

/// `foo` 1.0-1 to 1.0-4 in Base, one publish each, so 1.0-4 is current.
fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repos/Base");
    let publisher =
        dispatcher::FilesystemPublisher::new([("Base".to_string(), root.clone())]).with_tuf_signer("Base", common::make_signer(SEED));
    for rel in 1..=4 {
        publisher
            .publish_layer(&"Base".into(), &[item(dir.path(), "foo", rel)], &dispatcher::RunId::from(format!("R{rel}").as_str()))
            .unwrap();
    }
    let pins: std::collections::BTreeMap<String, (String, u32)> = [("foo".to_string(), ("1.0".to_string(), 4))].into();
    publisher.publish_provisional_pins(&"Base".into(), &pins, &pins).unwrap();
    Fx { dir, root }
}

fn policy(name: &str) -> RetentionRepoConfig {
    RetentionRepoConfig {
        name: name.into(),
        signed_before_root: None,
        older_than_days: None,
        no_provenance: false,
        buildroot_below: None,
        superseded: true,
        keep: 1,
        budget: "50G".into(),
    }
}

fn config(fx: &Fx, dry_run: bool, repos: Vec<RetentionRepoConfig>) -> Config {
    let state = fx.dir.path().join("state");
    let mut cfg = common::sample_config(state.clone(), state.join("sock"));
    cfg.stage_repos = vec![dispatcher::StageRepoConfig {
        signing_key_seed_hex: Some(hex::encode([SEED; 32])),
        ..common::stage_repo("Base", fx.root.clone())
    }];
    cfg.retention = RetentionConfig {
        enabled: true,
        dry_run,
        gc_min_age_secs: 0,
        repos,
        blessed_list: Some(fx.dir.path().join("blessed-bases.list")),
        ..Default::default()
    };
    cfg
}

fn blob(fx: &Fx, name: &str, rel: u64) -> PathBuf {
    let sha = hex::encode(sha2::Sha256::digest(format!("{name}-{rel}-payload").as_bytes()));
    fx.root.join("data").join(&sha[..2]).join(&sha[2..4]).join(sha)
}

fn archive(fx: &Fx) -> String {
    std::fs::read_to_string(fx.root.join(repo_server::ARCHIVE_FILE)).unwrap()
}

#[test]
fn a_pass_evicts_within_the_policy_and_the_next_reaps_it() {
    let fx = fixture();
    let cfg = config(&fx, false, vec![policy("Base")]);
    let first = dispatcher::run_retention_pass(&cfg, SystemTime::now());
    assert_eq!(first.len(), 1);
    let p = &first[0];
    assert_eq!(p.error, None);
    assert_eq!((p.builds, p.evicted_keys, p.gc_blobs), (2, 2, 0), "{p:?}");
    assert!(p.frees_bytes > 0);
    assert!(blob(&fx, "foo", 1).exists(), "the reap waits for the next pass");

    let second = dispatcher::run_retention_pass(&cfg, SystemTime::now());
    let p = &second[0];
    assert_eq!(p.error, None);
    assert_eq!((p.builds, p.evicted_keys, p.gc_blobs, p.already_evicted), (0, 0, 2, 2), "{p:?}");
    assert!(!blob(&fx, "foo", 1).exists() && !blob(&fx, "foo", 2).exists());
    assert!(blob(&fx, "foo", 3).exists() && blob(&fx, "foo", 4).exists(), "keep 1 and the current build stay");
}

#[test]
fn a_dry_run_plans_and_writes_nothing() {
    let fx = fixture();
    let before = archive(&fx);
    let cfg = config(&fx, true, vec![policy("Base")]);
    let p = &dispatcher::run_retention_pass(&cfg, SystemTime::now())[0];
    assert_eq!(p.error, None);
    assert!(p.dry_run);
    assert_eq!((p.builds, p.evicted_keys), (2, 0));
    assert_eq!(archive(&fx), before);
}

#[test]
fn the_age_is_measured_from_each_pass() {
    let fx = fixture();
    let aged = RetentionRepoConfig { older_than_days: Some(30), superseded: false, ..policy("Base") };
    let cfg = config(&fx, true, vec![aged]);
    let now = SystemTime::now();
    assert_eq!(dispatcher::run_retention_pass(&cfg, now)[0].builds, 0, "nothing is 30 days old yet");
    let later = now + std::time::Duration::from_secs(31 * 86_400);
    assert_eq!(dispatcher::run_retention_pass(&cfg, later)[0].builds, 2, "the same policy, a month on");
}

#[test]
fn an_age_past_what_a_clock_holds_ages_nothing_out() {
    let fx = fixture();
    let never = RetentionRepoConfig { older_than_days: Some(u64::MAX / 86_400 + 1), superseded: false, ..policy("Base") };
    let p = &dispatcher::run_retention_pass(&config(&fx, true, vec![never]), SystemTime::now())[0];
    assert_eq!((p.error.as_deref(), p.builds), (None, 0), "{p:?}");
}

#[test]
fn a_repo_it_must_not_touch_is_skipped_and_the_pass_goes_on() {
    let fx = fixture();
    std::fs::write(fx.dir.path().join("blessed-bases.list"), "Blessed\n").unwrap();
    let mut cfg = config(&fx, false, vec![policy("Nope"), policy("Blessed"), policy("Mirror"), policy("Keyless"), policy("Base")]);
    cfg.stage_repos.push(common::stage_repo("Blessed", fx.root.clone()));
    cfg.stage_repos.push(dispatcher::StageRepoConfig {
        url: Some("https://example.invalid/Mirror".into()),
        ..common::stage_repo("Mirror", fx.root.clone())
    });
    cfg.stage_repos.push(common::stage_repo("Keyless", fx.root.clone()));
    let before = archive(&fx);
    let passes = dispatcher::run_retention_pass(&cfg, SystemTime::now());
    let why: Vec<String> = passes.iter().map(|p| p.error.clone().unwrap_or_default()).collect();
    assert!(why[0].contains("not in the topology"), "{why:?}");
    assert!(why[1].contains("blessed-bases.list"), "{why:?}");
    assert!(why[2].contains("federated mirror"), "{why:?}");
    assert!(why[3].contains("no gated seed"), "{why:?}");
    assert_eq!(why[4], "");
    assert_ne!(archive(&fx), before, "Base was still evicted from");
}

#[test]
fn an_unpublished_repo_is_skipped() {
    let fx = fixture();
    let mut cfg = config(&fx, false, vec![policy("Empty")]);
    cfg.stage_repos.push(common::stage_repo("Empty", fx.dir.path().join("repos/Empty")));
    let p = &dispatcher::run_retention_pass(&cfg, SystemTime::now())[0];
    assert!(p.error.as_deref().unwrap().contains("not published"), "{p:?}");
}

#[test]
fn retention_config_refuses_a_policy_that_names_nothing() {
    let parse = |t: &str| toml::from_str::<RetentionConfig>(t).map_err(|e| e.to_string()).and_then(|c| c.validate().map_err(|e| e.to_string()));
    assert!(parse("enabled = true\n[[repo]]\nname = \"Base\"\nolder_than_days = 365\n").is_ok());
    for (bad, says) in [
        ("[[repo]]\nname = \"Base\"\n", "name a selector"),
        ("[[repo]]\nname = \"Base\"\nsuperseded = true\nbudget = \"50\"\n", "not a budget"),
        ("[[repo]]\nname = \"Base\"\nsigned_before_root = 1\n", "at least 2"),
        ("[[repo]]\nname = \"B\"\nsuperseded = true\n[[repo]]\nname = \"B\"\nsuperseded = true\n", "named twice"),
        ("interval_secs = 0\n", "interval_secs"),
        ("[[repo]]\nname = \"Base\"\nolder_than = 3\n", "unknown field"),
    ] {
        let e = parse(bad).unwrap_err();
        assert!(e.contains(says), "{bad}: {e}");
    }
    let c: RetentionConfig = toml::from_str("[[repo]]\nname = \"Base\"\nsigned_before_root = 2\nolder_than_days = 90\n").unwrap();
    assert_eq!(c.interval_secs, 86_400);
    assert_eq!(
        c.repos[0].describe(),
        "signed by a key only roots before 2 enroll and published over 90 days ago; keep 2, budget 50G per pass"
    );
}

#[test]
fn a_pass_is_due_with_no_log() {
    assert!(dispatcher::retention_due(&Default::default(), std::time::Duration::from_secs(1), SystemTime::now()));
}
