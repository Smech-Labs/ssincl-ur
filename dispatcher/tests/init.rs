//! `dispatch init` -- first-run provisioning.
//!
//! Signing seeds and the auth verification key are per-machine secrets, so
//! they cannot ship in a package; dispatcher-init.service mints them on
//! first start. These pin the three properties that matter: the modes are
//! tight, a re-run never rotates a live key, and nothing secret reaches a
//! TOML. See docs/design/deployment-layout.md.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_dispatch");

fn init(root: &Path) -> std::process::Output {
    Command::new(BIN)
        .args(["init", "--root"])
        .arg(root)
        .output()
        .expect("spawn dispatch init")
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_mints_keys_and_seeds_a_topology() {
    let tmp = tempfile::tempdir().unwrap();
    let out = init(tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let keys = tmp.path().join("var/lib/dispatcher/keys");
    assert_eq!(mode(&keys), 0o700, "the keys dir must not be group-readable");
    for secret in ["stage.seed", "auth.seed"] {
        let p = keys.join(secret);
        assert!(p.is_file(), "{secret} not minted");
        assert_eq!(mode(&p), 0o600, "{secret} must be owner-only");
        let hex = std::fs::read_to_string(&p).unwrap();
        assert_eq!(hex.len(), 64, "{secret} is not a 32-byte hex seed");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{secret} is not hex");
    }
    // The public half is not a secret, but it lives in the gated dir so one
    // `rm -rf keys/` retires the pair together.
    assert_eq!(std::fs::read_to_string(keys.join("auth.pub.hex")).unwrap().len(), 64);
    assert!(tmp.path().join("var/lib/dispatcher/topology.toml").is_file());
}

#[test]
fn a_re_run_never_rotates_a_live_key() {
    // Rotation must be a deliberate `rm` plus a re-run -- an accidental
    // second start that re-minted would orphan every artifact signed so far.
    let tmp = tempfile::tempdir().unwrap();
    assert!(init(tmp.path()).status.success());
    let seed = tmp.path().join("var/lib/dispatcher/keys/stage.seed");
    let before = std::fs::read_to_string(&seed).unwrap();

    assert!(init(tmp.path()).status.success());
    assert_eq!(std::fs::read_to_string(&seed).unwrap(), before);
}

#[test]
fn init_writes_no_secret_into_any_toml() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(init(tmp.path()).status.success());
    let seed = std::fs::read_to_string(
        tmp.path().join("var/lib/dispatcher/keys/stage.seed"),
    )
    .unwrap();

    let topology =
        std::fs::read_to_string(tmp.path().join("var/lib/dispatcher/topology.toml")).unwrap();
    assert!(!topology.contains(&seed), "topology.toml carries the seed");
    assert!(!topology.contains("seed_hex"), "topology.toml = {topology}");
}

#[test]
fn init_does_not_touch_etc() {
    // /etc is operator-owned and read-only to the dispatch user; the factory
    // copy is tmpfiles' job, not init's.
    let tmp = tempfile::tempdir().unwrap();
    assert!(init(tmp.path()).status.success());
    assert!(!tmp.path().join("etc").exists(), "init must not create /etc");
}

fn subids(root: &Path) -> std::process::Output {
    Command::new(BIN)
        .args(["subids", "--root"])
        .arg(root)
        .output()
        .expect("spawn dispatch subids")
}

#[test]
fn subids_grants_the_service_account_a_range_above_every_other() {
    // Without a range pkg-build's install phase refuses to run, and a
    // package cannot ship one: this is the only thing that grants it.
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("subuid"), "sofar:100000:65536\nbuilder:300000:1000").unwrap();

    let out = subids(tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(etc.join("subuid")).unwrap(),
        "sofar:100000:65536\nbuilder:300000:1000\ndispatch:301000:65536\n",
        "a range past every granted one, on its own line"
    );
    assert_eq!(
        std::fs::read_to_string(etc.join("subgid")).unwrap(),
        "dispatch:100000:65536\n",
        "an absent file is created"
    );
    assert_eq!(mode(&etc.join("subgid")), 0o644);
}

#[test]
fn subids_never_moves_a_range_already_granted() {
    // Moving a range would orphan the ownership of everything a previous
    // build left in the account's namespace.
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    for f in ["subuid", "subgid"] {
        std::fs::write(etc.join(f), "other:100000:65536\ndispatch:500000:65536\n").unwrap();
    }
    for _ in 0..2 {
        assert!(subids(tmp.path()).status.success());
    }
    for f in ["subuid", "subgid"] {
        assert_eq!(
            std::fs::read_to_string(etc.join(f)).unwrap(),
            "other:100000:65536\ndispatch:500000:65536\n"
        );
    }
}

#[test]
fn a_nonsense_count_is_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .args(["subids", "--count", "0", "--root"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!tmp.path().join("etc").exists());
}
