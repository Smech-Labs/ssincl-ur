//! retain against two repos published by the real repo-server writer: Base,
//! whose root moved its targets key at version 2, and Common, whose current
//! build takes a Base payload as an input.

mod common;

use common::sha256_hex;
use dispatch_tui::error::Error;
use dispatch_tui::ops::retain::{self, Ask, Budget};
use dispatch_tui::ops::topology::Topology;
use pkg_tuf::{RoleName, Signer};
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use std::path::{Path, PathBuf};
use std::time::Duration;

const BASE: &str = "Sandcastle-Base";
const COMMON: &str = "Sandcastle-Common";

struct Fx {
    dir: tempfile::TempDir,
    base: PathBuf,
    topo: Topology,
    layout: deploy_env::Layout,
    seed: PathBuf,
    /// The root-1 targets key, and the root key root 2 enrolls.
    dev: Signer,
    root2: Signer,
}

fn public_key(s: &Signer, root: &pkg_tuf::Root) -> String {
    root.keys[s.keyid()].keyval.public.clone()
}

fn item(dir: &Path, name: &str, release: u32, key: &str) -> PublishItem {
    let payload = format!("{name}-{release}").into_bytes();
    let sha = sha256_hex(&payload);
    let mut m = common::manifest(name, "bin", "1", release, sha.clone(), vec![]);
    m.payload.size = payload.len() as u64;
    m.signature.public_key = key.to_string();
    let payload_path = dir.join(format!("{name}-{release}.pkg-data"));
    std::fs::write(&payload_path, &payload).unwrap();
    PublishItem {
        name: name.into(),
        subpkg: "bin".into(),
        version: "1".into(),
        release: release.into(),
        arch: "x86_64".into(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

fn pin(name: &str, release: u64) -> PinSet {
    PinSet {
        current: [(name.to_string(), Nvr { version: "1".into(), release })].into(),
        ..Default::default()
    }
}

/// The successor of `prev` with `clerk` alone on targets, snapshot and
/// timestamp, signed by the outgoing key and a fresh root key.
fn next_root(prev: &pkg_tuf::Root, outgoing: &Signer, clerk: &Signer) -> (Vec<u8>, Signer) {
    let offline = fresh();
    let mut r = prev.clone();
    r.version += 1;
    pkg_tuf::enroll(&mut r, RoleName::Root, &offline).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, clerk).unwrap();
    }
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        let keep = if role == RoleName::Root { offline.keyid() } else { clerk.keyid() };
        let others: Vec<String> = r.roles[role.as_str()].keyids.iter().filter(|k| *k != keep).cloned().collect();
        for k in others {
            pkg_tuf::revoke(&mut r, role, &k).unwrap();
        }
    }
    let bytes = outgoing.cosign(offline.sign_role(r).unwrap()).unwrap().to_json_bytes().unwrap();
    (bytes, offline)
}

fn fresh() -> Signer {
    let (_, private) = pkg_sign::generate();
    Signer::new(private).unwrap()
}

/// Base: `a` 1-1 and 1-2 signed by the root-1 key, 1-3 current under the
/// clerk root 2 enrolls. Common: `app` 1-1 current, built on Base `a` 1-1.
fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("repos").join(BASE);
    let common_root = dir.path().join("repos").join(COMMON);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::create_dir_all(&common_root).unwrap();

    let dev = fresh();
    let repo = Repo::open(&base).unwrap();
    repo.publish_layer(&[], Some(&pin("a", 1)), Some(&dev)).unwrap();
    let v1 = repo_server::latest_trusted_root(&base.join("metadata")).unwrap();
    let old = public_key(&dev, &v1);
    repo.publish_layer(&[item(dir.path(), "a", 1, &old), item(dir.path(), "a", 2, &old)], Some(&pin("a", 2)), Some(&dev))
        .unwrap();

    let (_, clerk_private) = pkg_sign::generate();
    let clerk_seed = hex::encode(clerk_private.as_bytes());
    let clerk = Signer::new(clerk_private).unwrap();
    let (bytes, root2) = next_root(&v1, &dev, &clerk);
    repo.install_root(&bytes, &clerk).unwrap();
    let v2 = repo_server::latest_trusted_root(&base.join("metadata")).unwrap();
    let new = public_key(&clerk, &v2);
    repo.publish_layer(&[item(dir.path(), "a", 3, &new)], Some(&pin("a", 3)), Some(&clerk)).unwrap();
    let seed = dir.path().join("Sandcastle-Base.seed");
    std::fs::write(&seed, clerk_seed).unwrap();

    let common = Repo::open(&common_root).unwrap();
    let csigner = fresh();
    common.publish_layer(&[item(dir.path(), "app", 1, &"00".repeat(32))], Some(&pin("app", 1)), Some(&csigner)).unwrap();
    attest(&common_root, "app", 1, &[(BASE, &sha256_hex(b"a-1"))]);

    let topo: Topology = toml::from_str(&format!(
        "[[stage_repos]]\nname = \"{BASE}\"\nroot = \"{}\"\n\n[[stage_repos]]\nname = \"{COMMON}\"\nroot = \"{}\"\n",
        base.display(),
        common_root.display()
    ))
    .unwrap();
    let layout = deploy_env::Layout::under(dir.path());
    Fx { dir, base, topo, layout, seed, dev, root2 }
}

fn attest(root: &Path, name: &str, release: u32, inputs: &[(&str, &str)]) {
    attest_built(root, name, release, inputs, BASE, 1);
}

fn attest_built(root: &Path, name: &str, release: u32, inputs: &[(&str, &str)], buildroot: &str, published: u64) {
    use pkg_format::provenance::*;
    let rec = Record {
        buildroot: Header {
            kind: KIND.into(),
            schema: SCHEMA,
            build_id: "b".into(),
            registry: "r".into(),
            registry_sha: "s".into(),
            buildroot_repo: buildroot.into(),
            source_date_epoch: 1,
            published,
            env_fingerprint: "e".into(),
            winning_probe: "make".into(),
            builder: "ur".into(),
            builder_version: "v0-test".into(),
            probe_policy_sha256: String::new(),
        },
        recipe: RecipeSection {
            name: name.into(),
            version: "1".into(),
            release,
            source_sha256: "x".into(),
            recipe_bundle_sha256: None,
        },
        input: inputs
            .iter()
            .map(|(repo, sha)| InputRef {
                repo: (*repo).into(),
                name: "a".into(),
                subpkg: "bin".into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
                payload_sha256: (*sha).into(),
                manifest_sha256: "m".into(),
                file_count: 1,
                origin: "build_dep".into(),
            })
            .collect(),
        output: Vec::new(),
        sources: Vec::new(),
        license_ref: Vec::new(),
        signature: None,
    };
    let bytes = rec.signed_bytes();
    let sha = sha256_hex(&bytes);
    let p = repo_layout::provenance_path(root, &sha).unwrap();
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, &bytes).unwrap();
    std::fs::write(
        root.join(format!("pkgs/{name}/bin/1/{release}/x86_64/provenance.toml")),
        stub_bytes("b", &format!("sha256:{sha}")),
    )
    .unwrap();
}

fn ask() -> Ask {
    Ask { keep: 0, budget: Budget::Bytes(1 << 30), ..Default::default() }
}

fn names(p: &retain::Plan) -> Vec<String> {
    p.plan.builds.iter().map(|b| b.build.to_string()).collect()
}

fn refused(e: Error) -> String {
    match e {
        Error::Refused { reason } => reason,
        other => panic!("not a refusal: {other}"),
    }
}

#[test]
fn the_retired_key_selects_what_another_repo_does_not_build_on() {
    let fx = fixture();
    let a = Ask { signed_before_root: Some(2), ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    assert_eq!(p.keys.len(), 1, "only the root-1 key retired");
    assert_eq!(names(&p), ["a 1-2"], "a 1-1 is an input of Common's current app");
    assert_eq!((p.plan.matched, p.plan.kept_protected), (2, 1));
    assert_eq!(p.protected.len(), 1);
    assert_eq!(p.plan.frees_bytes, 3);
}

#[test]
fn keep_holds_the_newest_superseded_builds() {
    let fx = fixture();
    let a = Ask { superseded: true, keep: 1, ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    assert!(names(&p).is_empty());
    assert_eq!((p.plan.kept_newest, p.plan.kept_protected), (1, 1));
}

#[test]
fn apply_evicts_in_one_roll_and_gc_frees_the_payload() {
    let fx = fixture();
    let a = Ask { signed_before_root: Some(2), ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    let out = retain::apply(&p, &fx.seed).unwrap();
    assert_eq!(out.evicted_keys, ["pkgs/a/bin/1/2/x86_64/pkg-meta"]);

    let again = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    assert!(names(&again).is_empty());
    assert_eq!(again.plan.already_evicted, 1);

    Repo::open(&fx.base).unwrap().gc(Duration::ZERO).unwrap();
    let blob = |p: &str| {
        let sha = sha256_hex(p.as_bytes());
        fx.base.join("data").join(&sha[..2]).join(&sha[2..4]).join(sha)
    };
    assert!(!blob("a-2").exists());
    assert!(blob("a-1").is_file() && blob("a-3").is_file());
    assert!(fx.base.join("pkgs/a/bin/1/2/x86_64/pkg-meta").is_file());
}

#[test]
fn an_input_taken_after_the_plan_is_refused_at_apply() {
    let fx = fixture();
    let a = Ask { signed_before_root: Some(2), ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    assert_eq!(names(&p), ["a 1-2"]);

    let common_root = fx.dir.path().join("repos").join(COMMON);
    attest(&common_root, "app", 1, &[(BASE, &sha256_hex(b"a-1")), (BASE, &sha256_hex(b"a-2"))]);

    let m = refused(retain::apply(&p, &fx.seed).unwrap_err());
    assert!(m.contains("a 1-2") && m.contains("Plan again"), "{m}");
    let archive = std::fs::read_to_string(fx.base.join(repo_server::ARCHIVE_FILE)).unwrap();
    assert!(!archive.contains("evicted"));
}

#[test]
fn a_wrong_seed_is_refused_before_anything_is_marked() {
    let fx = fixture();
    let a = Ask { signed_before_root: Some(2), ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    let (_, stranger) = pkg_sign::generate();
    let seed = fx.dir.path().join("stranger.seed");
    std::fs::write(&seed, hex::encode(stranger.as_bytes())).unwrap();
    assert!(retain::apply(&p, &seed).is_err());
    let archive = std::fs::read_to_string(fx.base.join(repo_server::ARCHIVE_FILE)).unwrap();
    assert!(!archive.contains("evicted"));
}

#[test]
fn refusals_name_what_to_do_instead() {
    let fx = fixture();
    let m = refused(retain::plan(&fx.topo, &fx.layout, BASE, &ask()).unwrap_err());
    assert!(m.contains("--superseded"), "{m}");

    for n in [1, 3] {
        let a = Ask { signed_before_root: Some(n), ..ask() };
        let m = refused(retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap_err());
        assert!(m.contains("must be 2 to 2"), "{m}");
    }

    let a = Ask { superseded: true, ..ask() };
    let m = refused(retain::plan(&fx.topo, &fx.layout, "Nope", &a).unwrap_err());
    assert!(m.contains("not in the topology"), "{m}");

    let blessed = fx.layout.config_file("blessed-bases.list");
    std::fs::create_dir_all(blessed.parent().unwrap()).unwrap();
    std::fs::write(&blessed, format!("# floors\n{BASE}\n")).unwrap();
    let m = refused(retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap_err());
    assert!(m.contains("blessed-bases.list"), "{m}");
}

#[test]
fn a_mirror_is_refused() {
    let fx = fixture();
    let topo: Topology = toml::from_str(&format!(
        "[[stage_repos]]\nname = \"{BASE}\"\nroot = \"{}\"\nurl = \"https://e.invalid/Base\"\n",
        fx.base.display()
    ))
    .unwrap();
    let a = Ask { superseded: true, ..ask() };
    let m = refused(retain::plan(&topo, &fx.layout, BASE, &a).unwrap_err());
    assert!(m.contains("federated mirror"), "{m}");
}

/// Common's current app takes nothing from Base, so no Base build is guarded.
fn unguard(fx: &Fx) {
    attest(&fx.dir.path().join("repos").join(COMMON), "app", 1, &[]);
}

/// a 1-1 built on Buildroot-3.1 in 2023-11, a 1-2 on Buildroot-4.1 in 2025-06.
fn attest_base(fx: &Fx) {
    attest_built(&fx.base, "a", 1, &[], "Buildroot-3.1", 1_700_000_000);
    attest_built(&fx.base, "a", 2, &[], "Buildroot-4.1", 1_750_000_000);
}

#[test]
fn no_provenance_selects_only_builds_without_a_record() {
    let fx = fixture();
    unguard(&fx);
    attest_built(&fx.base, "a", 2, &[], "Buildroot-4.1", 1_750_000_000);
    let a = Ask { no_provenance: true, ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    assert_eq!(names(&p), ["a 1-1"]);
    assert_eq!(p.plan.matched, 1);
}

#[test]
fn buildroot_below_is_a_strict_generation_floor() {
    let fx = fixture();
    unguard(&fx);
    attest_base(&fx);
    for (floor, want) in [(3, vec![]), (4, vec!["a 1-1"]), (5, vec!["a 1-1", "a 1-2"])] {
        let a = Ask { buildroot_below: Some(floor), ..ask() };
        let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
        assert_eq!(names(&p), want, "--buildroot-below {floor}");
    }
}

#[test]
fn before_selects_builds_published_before_the_date() {
    let fx = fixture();
    unguard(&fx);
    attest_base(&fx);
    for (date, want) in [("2023-11-14", vec![]), ("2024-01-01", vec!["a 1-1"]), ("2026-01-01", vec!["a 1-1", "a 1-2"])] {
        let a = Ask { before: Some(retain::parse_date(date).unwrap()), ..ask() };
        let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
        assert_eq!(names(&p), want, "--before {date}");
    }
}

#[test]
fn a_build_count_budget_takes_the_oldest_first() {
    let fx = fixture();
    unguard(&fx);
    attest_base(&fx);
    let a = Ask { superseded: true, budget: Budget::Builds(1), ..ask() };
    let p = retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap();
    assert_eq!(names(&p), ["a 1-1"]);
    assert_eq!(p.plan.over_budget, 1);
}

#[test]
fn a_key_enrolled_again_later_is_not_retired() {
    let fx = fixture();
    let v2 = repo_server::latest_trusted_root(&fx.base.join("metadata")).unwrap();
    let (bytes, _) = next_root(&v2, &fx.root2, &fx.dev);
    Repo::open(&fx.base).unwrap().install_root(&bytes, &fx.dev).unwrap();
    let a = Ask { signed_before_root: Some(2), ..ask() };
    let m = refused(retain::plan(&fx.topo, &fx.layout, BASE, &a).unwrap_err());
    assert!(m.contains("nothing is signed by a retired key"), "{m}");
}
