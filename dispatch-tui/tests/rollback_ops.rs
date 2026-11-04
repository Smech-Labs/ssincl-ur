//! Rollback against a repo published by the real repo-server writer and a real git registry.

mod common;

use common::sha256_hex;
use dispatch_tui::client::Snapshot;
use dispatch_tui::error::Error;
use dispatch_tui::ops::rollback::{self, RollPins, Step, Vr};
use dispatch_tui::ops::topology::Topology;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use std::path::{Path, PathBuf};

const REPO: &str = "Sandcastle-Base";

struct Fx {
    _dir: tempfile::TempDir,
    root: PathBuf,
    registry: PathBuf,
    topo: Topology,
    snap: Snapshot,
    signer: pkg_tuf::Signer,
}

fn vr(release: u64) -> Vr {
    Vr {
        version: "2.44".into(),
        release,
    }
}

fn item(dir: &Path, subpkg: &str, release: u32, arch: &str) -> PublishItem {
    let payload = format!("{subpkg}-{release}-{arch}").into_bytes();
    let sha = sha256_hex(&payload);
    let file = common::regular(
        &format!("/usr/share/glibc/{}", subpkg.replace('/', "-")),
        0o644,
        "11".repeat(32),
        0,
    );
    let mut m = common::manifest("glibc", subpkg, "2.44", release, sha.clone(), vec![file]);
    m.package.arch = arch.into();
    m.payload.size = payload.len() as u64;
    let payload_path = dir.join(format!(
        "{}-{release}-{arch}.pkg-data",
        subpkg.replace('/', "-")
    ));
    std::fs::write(&payload_path, &payload).unwrap();
    PublishItem {
        name: "glibc".into(),
        subpkg: subpkg.into(),
        version: "2.44".into(),
        release: release.into(),
        arch: arch.into(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.org")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.org")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn recipe(registry: &Path, name: &str, release: u64) {
    let d = registry.join("recipes").join(name);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("recipe.toml"),
        format!("[recipe]\nname = \"{name}\"\nversion = \"2.44\"\nrelease = {release}\n"),
    )
    .unwrap();
}

/// glibc 2.44-8 (lib x86_64, data noarch) and 2.44-9, which adds two
/// noarch locale subpackages; the repo pins -9 and so does the registry,
/// whose -9 landed in a batch commit with zlib.
fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repos").join(REPO);
    let (_, private) = pkg_sign::generate();
    let hex = hex::encode(private.to_bytes().as_slice());
    let signer = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
    let seed_path = dir.path().join(format!("{REPO}.seed"));
    std::fs::write(&seed_path, format!("{hex}\n")).unwrap();

    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let d = dir.path();
    let mut items = vec![item(d, "lib", 8, "x86_64"), item(d, "data", 8, "noarch")];
    items.extend([
        item(d, "lib", 9, "x86_64"),
        item(d, "data", 9, "noarch"),
        item(d, "locale/en_US", 9, "noarch"),
        item(d, "locale/de_DE", 9, "noarch"),
    ]);
    repo.publish_layer(&items, None, Some(&signer)).unwrap();
    pin(&root, &signer, 9);

    let registry = dir.path().join("recipes").join("base");
    std::fs::create_dir_all(&registry).unwrap();
    git(&registry, &["init", "-q", "-b", "main"]);
    std::fs::write(registry.join("registry.toml"), "").unwrap();
    recipe(&registry, "glibc", 8);
    recipe(&registry, "zlib", 1);
    git(&registry, &["add", "-A"]);
    git(&registry, &["commit", "-qm", "seed"]);
    recipe(&registry, "glibc", 9);
    recipe(&registry, "zlib", 2);
    git(&registry, &["commit", "-qam", "flush 2 members"]);
    recipe(&registry, "zlib", 3);
    git(&registry, &["commit", "-qam", "zlib: 2.44-3"]);

    let topo: Topology = toml::from_str(&format!(
        "[[registries]]\nname = \"base\"\nlocal_path = \"{}\"\n\n\
         [[stage_repos]]\nname = \"{REPO}\"\nroot = \"{}\"\nrealizes = \"base\"\nprimary = true\n\n\
         [[stage_repos]]\nname = \"Leg\"\nroot = \"{}\"\nrealizes = \"base\"\n",
        registry.display(),
        root.display(),
        root.display()
    ))
    .unwrap();
    let snap: Snapshot = serde_json::from_str(&format!(
        r#"{{"repos":[{{"name":"{REPO}","trust":{{"trust_root_path":"/t.json",
            "has_signing_key":true,"signing_key_path":"{}"}}}}]}}"#,
        seed_path.display()
    ))
    .unwrap();
    Fx {
        _dir: dir,
        root,
        registry,
        topo,
        snap,
        signer,
    }
}

fn pin(root: &Path, signer: &pkg_tuf::Signer, release: u32) {
    let pins = PinSet {
        current: [(
            "glibc".to_string(),
            Nvr {
                version: "2.44".into(),
                release: release.into(),
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    Repo::open(root)
        .unwrap()
        .publish_layer(&[], Some(&pins), Some(signer))
        .unwrap();
}

/// The dispatcher's rule for a reconcile with nothing published: the
/// registry's N-V-R, when the archive holds it.
struct FromRegistry<'a>(&'a Fx);

impl RollPins for FromRegistry<'_> {
    fn roll(&self, root: &Path) -> Result<Vec<String>, Error> {
        let text = std::fs::read(self.0.registry.join("recipes/glibc/recipe.toml")).unwrap();
        let at = rollback::recipe_vr(&text).unwrap();
        pin(root, &self.0.signer, at.release as u32);
        Ok(vec!["reconcile-pins: 1 re-rolled".into()])
    }
}

/// A re-roll that moves nothing: a registry the daemon does not read.
struct Stuck;

impl RollPins for Stuck {
    fn roll(&self, _: &Path) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }
}

fn refusal<T: std::fmt::Debug>(r: Result<T, Error>) -> String {
    match r {
        Err(Error::Refused { reason }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn archive_keys(root: &Path) -> String {
    String::from_utf8(std::fs::read(root.join("metadata/archive.json")).unwrap()).unwrap()
}

#[test]
fn survey_groups_every_arch_of_a_release_and_names_both_pins() {
    let fx = fixture();
    let s = rollback::survey(&fx.topo, REPO, "glibc").unwrap();
    assert_eq!(s.registry, "base");
    assert_eq!(s.pinned, Some(vr(9)));
    assert_eq!(s.registry_at, Some(vr(9)));
    let got: Vec<String> = s.releases.iter().map(|r| r.vr.to_string()).collect();
    assert_eq!(got, ["2.44-9", "2.44-8"]);
    let nine = &s.releases[0];
    assert!(nine.complete());
    assert_eq!(
        nine.arches().into_iter().collect::<Vec<_>>(),
        ["noarch", "x86_64"]
    );
    assert!(nine.subpkgs().contains("locale/en_US"));
    assert_eq!(rollback::names(&fx.root).unwrap(), ["glibc"]);
    assert_eq!(
        rollback::repos(&fx.topo),
        [(REPO.to_string(), "base".to_string())]
    );
}

#[test]
fn a_rollback_commits_the_recipe_moves_the_pin_then_retracts_every_arch() {
    let fx = fixture();
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    assert_eq!(plan.drop, Some(vr(9)));
    assert!(matches!(plan.steps[0], Step::Commit { .. }));
    assert!(matches!(plan.steps[1], Step::Pins));
    let Step::Retract(r) = &plan.steps[2] else {
        panic!("{:?}", plan.steps)
    };
    let mut arches: Vec<&str> = r.iter().map(|p| p.build.nvra.arch.as_str()).collect();
    arches.sort();
    assert_eq!(arches, ["noarch", "x86_64"], "noarch goes with the rest");
    assert_eq!(plan.removes, ["locale/de_DE", "locale/en_US"]);
    assert!(plan.adds.is_empty());
    let said: Vec<String> = plan.steps.iter().map(|s| s.describe(&plan)).collect();
    assert!(
        said[0].contains("recipes/glibc 2.44-9 -> 2.44-8"),
        "{said:?}"
    );
    assert!(
        said[2].contains("noarch + x86_64") || said[2].contains("x86_64 + noarch"),
        "{said:?}"
    );

    let mut lines = Vec::new();
    rollback::apply(&plan, &FromRegistry(&fx), &mut |l| lines.push(l)).unwrap();

    let msg = git(&fx.registry, &["log", "-1", "--format=%B"]);
    assert!(msg.starts_with("glibc: roll back to 2.44-8\n"), "{msg}");
    for t in [
        "Recipe: glibc",
        "Version: 2.44-8",
        "Rolled-Back-From: 2.44-9",
        "Repo: Sandcastle-Base",
    ] {
        assert!(msg.contains(t), "{t} in {msg}");
    }
    assert_eq!(
        git(&fx.registry, &["show", "--name-only", "--format=", "HEAD"]),
        "recipes/glibc/recipe.toml",
        "only glibc, never the batch's zlib"
    );
    assert!(git(&fx.registry, &["show", "HEAD:recipes/zlib/recipe.toml"]).contains("release = 3"));
    assert!(git(&fx.registry, &["status", "--porcelain"]).is_empty());

    assert_eq!(rollback::read_pins(&fx.root).unwrap()["glibc"], vr(8));
    let archive = archive_keys(&fx.root);
    assert!(!archive.contains("/2.44/9/"), "{archive}");
    assert!(archive.contains("pkgs/glibc/data/2.44/8/noarch/pkg-meta"));
    assert!(
        lines.iter().any(|l| l.contains("glibc pins 2.44-8")),
        "{lines:?}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.contains("retracted")).count(),
        2,
        "{lines:?}"
    );

    let again = refusal(rollback::plan(
        &fx.topo,
        &fx.snap,
        REPO,
        "glibc",
        &vr(8),
        true,
    ));
    assert!(again.contains("nothing to roll back"), "{again}");
}

#[test]
fn x_keeps_the_dropped_build_archived() {
    let fx = fixture();
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), false).unwrap();
    assert_eq!(plan.steps.len(), 2);
    rollback::apply(&plan, &FromRegistry(&fx), &mut |_| {}).unwrap();
    assert!(archive_keys(&fx.root).contains("/2.44/9/"));

    let drop = rollback::plan_drop(&fx.topo, &fx.snap, REPO, "glibc", &vr(9)).unwrap();
    let Step::Retract(r) = &drop.steps[0] else {
        panic!()
    };
    assert_eq!(r.len(), 2);
    rollback::apply(&drop, &Stuck, &mut |_| {}).unwrap();
    assert!(!archive_keys(&fx.root).contains("/2.44/9/"));
}

#[test]
fn a_registry_already_rolled_back_resumes_at_the_pins() {
    let fx = fixture();
    recipe(&fx.registry, "glibc", 8);
    git(&fx.registry, &["commit", "-qam", "by hand"]);
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    assert!(matches!(plan.steps[0], Step::Pins));
    assert!(matches!(plan.steps[1], Step::Retract(_)));
    assert_eq!(
        plan.drop,
        Some(vr(9)),
        "the pin still names the build to drop"
    );
}

#[test]
fn a_pin_that_did_not_move_stops_before_anything_is_retracted() {
    let fx = fixture();
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    let why = refusal(rollback::apply(&plan, &Stuck, &mut |_| {}));
    assert!(why.contains("pins glibc 2.44-9, not 2.44-8"), "{why}");
    assert!(
        archive_keys(&fx.root).contains("/2.44/9/"),
        "nothing retracted"
    );
}

#[test]
fn a_dropped_pin_is_still_rolled_back_from_the_registry() {
    let fx = fixture();
    Repo::open(&fx.root)
        .unwrap()
        .publish_layer(&[], Some(&PinSet::default()), Some(&fx.signer))
        .unwrap();
    let s = rollback::survey(&fx.topo, REPO, "glibc").unwrap();
    assert_eq!(s.pinned, None);
    assert_eq!(
        rollback::names(&fx.root).unwrap(),
        ["glibc"],
        "the archive still names it"
    );
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    assert_eq!(plan.drop, Some(vr(9)));
    rollback::apply(&plan, &FromRegistry(&fx), &mut |_| {}).unwrap();
    assert_eq!(rollback::read_pins(&fx.root).unwrap()["glibc"], vr(8));
}

#[test]
fn an_incomplete_target_is_refused() {
    let fx = fixture();
    std::fs::remove_file(fx.root.join("pkgs/glibc/data/2.44/8/noarch/pkg-meta")).unwrap();
    let why = refusal(rollback::plan(
        &fx.topo,
        &fx.snap,
        REPO,
        "glibc",
        &vr(8),
        true,
    ));
    assert!(why.contains("data (noarch) missing"), "{why}");
}

#[test]
fn a_target_short_of_an_arch_is_refused() {
    let fx = fixture();
    let d = fx._dir.path();
    Repo::open(&fx.root)
        .unwrap()
        .publish_layer(&[item(d, "data", 7, "noarch")], None, Some(&fx.signer))
        .unwrap();
    let why = refusal(rollback::plan(
        &fx.topo,
        &fx.snap,
        REPO,
        "glibc",
        &vr(7),
        true,
    ));
    assert!(why.contains("has no x86_64 build"), "{why}");
}

#[test]
fn a_target_the_registry_never_carried_is_refused() {
    let fx = fixture();
    let d = fx._dir.path();
    Repo::open(&fx.root)
        .unwrap()
        .publish_layer(
            &[item(d, "lib", 7, "x86_64"), item(d, "data", 7, "noarch")],
            None,
            Some(&fx.signer),
        )
        .unwrap();
    let why = refusal(rollback::plan(
        &fx.topo,
        &fx.snap,
        REPO,
        "glibc",
        &vr(7),
        true,
    ));
    assert!(why.contains("no commit"), "{why}");
}

#[test]
fn a_dirty_recipe_is_refused_and_left_alone() {
    let fx = fixture();
    std::fs::write(fx.registry.join("recipes/glibc/notes"), "wip\n").unwrap();
    let e = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap_err();
    assert!(matches!(e, Error::Registry(_)), "{e:?}");
    assert!(e.to_string().contains("uncommitted"), "{e}");
    assert!(fx.registry.join("recipes/glibc/notes").exists());
}

#[test]
fn the_registry_moving_after_the_plan_is_refused_at_apply() {
    let fx = fixture();
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    recipe(&fx.registry, "glibc", 10);
    git(&fx.registry, &["commit", "-qam", "glibc: 2.44-10"]);
    let why = refusal(rollback::apply(&plan, &FromRegistry(&fx), &mut |_| {}));
    assert!(why.contains("now 2.44-10, not 2.44-9"), "{why}");
    assert_eq!(rollback::read_pins(&fx.root).unwrap()["glibc"], vr(9));
}

#[test]
fn only_a_registrys_primary_repo_can_roll_back() {
    let fx = fixture();
    let why = refusal(rollback::survey(&fx.topo, "Leg", "glibc"));
    assert!(why.contains("not the primary repo"), "{why}");
    let why = refusal(rollback::survey(&fx.topo, "Nowhere", "glibc"));
    assert!(why.contains("not in the topology"), "{why}");
}

#[test]
fn the_pinned_build_cannot_be_dropped_on_its_own() {
    let fx = fixture();
    let why = refusal(rollback::plan_drop(
        &fx.topo,
        &fx.snap,
        REPO,
        "glibc",
        &vr(9),
    ));
    assert!(why.contains("roll back to another build first"), "{why}");
}

#[test]
fn a_mirror_is_rolled_back_at_its_source() {
    let mut fx = fixture();
    fx.topo.stage_repos[0].url = Some("https://e.invalid/Base".into());
    let why = refusal(rollback::survey(&fx.topo, REPO, "glibc"));
    assert!(why.contains("federated mirror; roll back at the source"), "{why}");
}

#[test]
fn a_registry_without_the_recipe_cannot_drive_a_pin() {
    let fx = fixture();
    git(&fx.registry, &["rm", "-rq", "recipes/glibc"]);
    git(&fx.registry, &["commit", "-qm", "glibc: drop"]);
    let why = refusal(rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true));
    assert!(why.contains("registry base carries no recipes/glibc/recipe.toml"), "{why}");
}

#[test]
fn an_evicted_build_is_not_whole_and_says_why() {
    let fx = fixture();
    let b8 = repo_server::BuildId { name: "glibc".into(), version: "2.44".into(), release: 8 };
    Repo::open(&fx.root).unwrap().evict(&fx.signer, &[b8]).unwrap();

    let s = rollback::survey(&fx.topo, REPO, "glibc").unwrap();
    let r8 = s.release(&vr(8)).unwrap();
    assert!(r8.evicted() && !r8.complete());
    assert!(!s.release(&vr(9)).unwrap().evicted());
    let why = refusal(rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true));
    assert!(why.contains("data (noarch, evicted)") && why.contains("lib (x86_64, evicted)"), "{why}");
}

/// The daemon's re-roll failing outright after the registry commit landed.
struct Down;

impl RollPins for Down {
    fn roll(&self, _: &Path) -> Result<Vec<String>, Error> {
        Err(Error::Wire("daemon down".into()))
    }
}

#[test]
fn a_failed_reroll_after_the_commit_leaves_the_commit_and_retracts_nothing() {
    let fx = fixture();
    let plan = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    let mut said = Vec::new();
    let e = rollback::apply(&plan, &Down, &mut |l| said.push(l)).unwrap_err();
    assert!(e.to_string().contains("daemon down"), "{e}");
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].starts_with("base: committed "), "{said:?}");
    assert_eq!(git(&fx.registry, &["log", "-1", "--format=%s"]), "glibc: roll back to 2.44-8");
    assert_eq!(rollback::read_pins(&fx.root).unwrap()["glibc"], vr(9));
    assert!(archive_keys(&fx.root).contains("/2.44/9/"), "nothing retracted");

    // The rerun resumes at the pins: the registry already says 2.44-8.
    let again = rollback::plan(&fx.topo, &fx.snap, REPO, "glibc", &vr(8), true).unwrap();
    assert!(matches!(again.steps[0], Step::Pins), "{:?}", again.steps);
}
