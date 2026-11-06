//! The retention helpers dispatch-tui and the dispatcher share: budgets, the
//! retired-key cut over a verified root chain, and the timer's pass log.

mod common;

use common::{build_item, fresh_signer, pins};
use pkg_tuf::{RoleName, Root, Signer};
use repo_server::{
    Budget, Error, RETENTION_LOG_KEEP, Repo, RetentionLog, RetentionPass, RetentionTimer, latest_trusted_root,
    parse_budget, retired_targets_keys,
};

#[test]
fn budgets_read_bytes_or_builds() {
    assert_eq!(parse_budget("50G").unwrap(), Budget::Bytes(50 << 30));
    assert_eq!(parse_budget("512M").unwrap(), Budget::Bytes(512 << 20));
    assert_eq!(parse_budget("1T").unwrap(), Budget::Bytes(1 << 40));
    assert_eq!(parse_budget("200builds").unwrap(), Budget::Builds(200));
    assert_eq!(parse_budget("17179869183G").unwrap(), Budget::Bytes(17179869183 << 30));
    assert_eq!(Budget::Bytes(5).split(), (Some(5), None));
    assert_eq!(Budget::Builds(3).split(), (None, Some(3)));
    for bad in ["", "G", "0G", "50", "50g", "-1G", "0builds", "xbuilds", "17179869184G", "16777216T", "\u{e9}G"] {
        assert!(matches!(parse_budget(bad), Err(Error::RetentionRefused { .. })), "{bad}");
    }
}

/// Root 2 moves the targets role (and every other) from `dev` to `clerk`.
fn rotate(prev: &Root, dev: &Signer, clerk: &Signer) -> Vec<u8> {
    let mut r = prev.clone();
    r.version += 1;
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, clerk).unwrap();
        pkg_tuf::revoke(&mut r, role, dev.keyid()).unwrap();
    }
    dev.cosign(clerk.sign_role(r).unwrap()).unwrap().to_json_bytes().unwrap()
}

fn two_roots() -> (tempfile::TempDir, std::path::PathBuf, Root) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let dev = fresh_signer();
    let item = build_item(dir.path(), "xz", "bin", "5.6", b"xz");
    repo.publish_layer(&[item], Some(&pins(&[("xz", "5.6")])), Some(&dev)).unwrap();
    let meta = root.join("metadata");
    let v1 = latest_trusted_root(&meta).unwrap();
    let clerk = fresh_signer();
    repo.install_root(&rotate(&v1, &dev, &clerk), &clerk).unwrap();
    (dir, meta, v1)
}

#[test]
fn the_retired_keys_are_the_ones_no_later_root_enrolls() {
    let (_dir, meta, v1) = two_roots();
    let keys = retired_targets_keys(&meta, 2).unwrap();
    let dev: Vec<String> = v1.roles["targets"].keyids.iter().map(|id| v1.keys[id].keyval.public.to_ascii_lowercase()).collect();
    assert_eq!(keys, dev.into_iter().collect());
    for n in [0, 1, 3] {
        assert!(matches!(retired_targets_keys(&meta, n), Err(Error::RetentionRefused { .. })), "{n}");
    }
}

#[test]
fn a_root_chain_that_does_not_verify_retires_nothing() {
    let (_dir, meta, _) = two_roots();
    let p = meta.join("2.root.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["signed"]["expires"] = "2030-01-01T00:00:00Z".into();
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let e = retired_targets_keys(&meta, 2).unwrap_err();
    assert!(e.to_string().contains("2.root.json did not verify"), "{e}");
}

#[test]
fn a_root_declaring_the_wrong_version_is_refused() {
    let (_dir, meta, _) = two_roots();
    std::fs::copy(meta.join("1.root.json"), meta.join("3.root.json")).unwrap();
    std::fs::remove_file(meta.join("2.root.json")).unwrap();
    std::fs::rename(meta.join("3.root.json"), meta.join("2.root.json")).unwrap();
    assert!(retired_targets_keys(&meta, 2).is_err());
}

fn pass(repo: &str, n: usize) -> RetentionPass {
    RetentionPass { repo: repo.into(), at: format!("2026-11-{:02}T00:00:00Z", n % 28 + 1), builds: n, ..Default::default() }
}

#[test]
fn the_pass_log_keeps_the_timer_and_the_newest_passes() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("retention.json");
    assert_eq!(RetentionLog::read(&p).unwrap(), RetentionLog::default());
    let timer = RetentionTimer { enabled: true, dry_run: true, interval_secs: 60, policies: vec![("Base".into(), "x".into())] };
    RetentionLog::record(&p, timer.clone(), (0..RETENTION_LOG_KEEP).map(|n| pass("Base", n)).collect()).unwrap();
    RetentionLog::record(&p, RetentionTimer::default(), vec![pass("Common", 900), pass("Base", 901)]).unwrap();
    let log = RetentionLog::read(&p).unwrap();
    assert_eq!(log.timer, RetentionTimer::default());
    assert_eq!(log.passes.len(), RETENTION_LOG_KEEP);
    assert_eq!(log.passes[0].builds, 2);
    assert_eq!(log.last("Base").unwrap().builds, 901);
    assert_eq!(log.last("Common").unwrap().builds, 900);
    assert!(log.last("Other").is_none());
    assert!(!dir.path().join("retention.json.tmp").exists());
}

#[test]
fn a_damaged_pass_log_reads_as_an_error_and_is_rewritten_by_the_next_pass() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("retention.json");
    std::fs::write(&p, b"{not json").unwrap();
    assert!(matches!(RetentionLog::read(&p), Err(Error::RetentionRefused { .. })));
    RetentionLog::record(&p, RetentionTimer::default(), vec![pass("Base", 1)]).unwrap();
    assert_eq!(RetentionLog::read(&p).unwrap().passes.len(), 1);
}
