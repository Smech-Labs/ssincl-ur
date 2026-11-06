//! `Repo::evict`, `Repo::retention_plan` and `Repo::current_inputs`, and how
//! validate and gc treat an evicted build.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use common::{fresh_signer, sha256_hex};
use repo_server::{BuildId, Error, Nvr, PinSet, PublishItem, Repo, RetentionPolicy};

mod common;

const OLD_KEY: &str = "aa";
const NEW_KEY: &str = "bb";

struct Fixture {
    tmp: tempfile::TempDir,
    repo: Repo,
    signer: pkg_tuf::Signer,
}

impl Fixture {
    fn new() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let repo = Repo::open(tmp.path()).unwrap();
        Fixture { tmp, repo, signer: fresh_signer() }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    /// Publish `name` `version`-`release` with one subpackage per payload, and
    /// pin `pin` (name -> version-release) in the same roll.
    fn publish(&self, name: &str, version: &str, release: u32, key: &str, subs: &[(&str, &[u8])], pin: &[(&str, &str, u64)]) {
        let items: Vec<PublishItem> = subs
            .iter()
            .map(|(sub, payload)| {
                let mut m = common::manifest(name, sub, version, &sha256_hex(payload), payload.len() as u64);
                m.package.release = release;
                m.signature.public_key = key.repeat(32);
                common::item_for(self.root(), &m, payload)
            })
            .collect();
        let pins = PinSet {
            current: pin
                .iter()
                .map(|(n, v, r)| ((*n).to_string(), Nvr { version: (*v).to_string(), release: *r }))
                .collect(),
            ..Default::default()
        };
        self.repo.publish_layer(&items, Some(&pins), Some(&self.signer)).unwrap();
    }

    fn meta(&self, name: &str, sub: &str, version: &str, release: u32) -> PathBuf {
        self.root().join(format!("pkgs/{name}/{sub}/{version}/{release}/x86_64/pkg-meta"))
    }

    fn blob(&self, payload: &[u8]) -> PathBuf {
        let sha = sha256_hex(payload);
        self.root().join("data").join(&sha[..2]).join(&sha[2..4]).join(sha)
    }

    fn archive(&self) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(self.root().join(repo_server::ARCHIVE_FILE)).unwrap()).unwrap()
    }

    fn evicted_mark(&self, key: &str) -> Option<String> {
        self.archive()["targets"][key]["custom"]["evicted"].as_str().map(str::to_string)
    }

    fn targets_version(&self) -> u64 {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.root().join("metadata/targets.json")).unwrap()).unwrap();
        v["signed"]["version"].as_u64().unwrap()
    }

    /// A record beside each subpackage of a build, published at `published`,
    /// built on `buildroot`, taking `inputs` (repo, payload sha) as inputs.
    fn attest(&self, build: (&str, &str, u32), subs: &[&str], published: u64, buildroot: &str, inputs: &[(&str, &str)]) {
        self.attest_outputs(build, subs, published, buildroot, inputs, &[]);
    }

    /// As [`Fixture::attest`], the record also listing `outputs` (subpkg,
    /// payload sha) on x86_64.
    fn attest_outputs(
        &self,
        (name, version, release): (&str, &str, u32),
        subs: &[&str],
        published: u64,
        buildroot: &str,
        inputs: &[(&str, &str)],
        outputs: &[(&str, &str)],
    ) {
        use pkg_format::provenance::*;
        let rec = Record {
            buildroot: Header {
                kind: KIND.into(),
                schema: SCHEMA,
                build_id: format!("{name}-{release}"),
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
                version: version.into(),
                release,
                source_sha256: "x".into(),
                recipe_bundle_sha256: None,
            },
            input: inputs
                .iter()
                .map(|(repo, sha)| InputRef {
                    repo: (*repo).into(),
                    name: "dep".into(),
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
            output: outputs
                .iter()
                .map(|(sub, sha)| OutputRef {
                    name: name.into(),
                    subpkg: (*sub).into(),
                    version: version.into(),
                    release,
                    arch: "x86_64".into(),
                    payload_sha256: (*sha).into(),
                })
                .collect(),
            sources: Vec::new(),
            license_ref: Vec::new(),
            signature: None,
        };
        let bytes = rec.signed_bytes();
        let sha = sha256_hex(&bytes);
        let p = repo_layout::provenance_path(self.root(), &sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &bytes).unwrap();
        for sub in subs {
            std::fs::write(
                self.meta(name, sub, version, release).with_file_name("provenance.toml"),
                stub_bytes("b", &format!("sha256:{sha}")),
            )
            .unwrap();
        }
    }
}

fn build(name: &str, version: &str, release: u64) -> BuildId {
    BuildId { name: name.into(), version: version.into(), release }
}

fn names(plan: &repo_server::RetentionPlan) -> Vec<String> {
    plan.builds.iter().map(|b| b.build.to_string()).collect()
}

#[test]
fn evict_marks_every_subpackage_keeps_the_metadata_and_gc_reaps_the_payload() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1-bin"), ("lib", b"z1-lib")], &[("zlib", "1.3", 1)]);
    f.publish("zlib", "1.3", 2, NEW_KEY, &[("bin", b"z2-bin"), ("lib", b"z2-lib")], &[("zlib", "1.3", 2)]);

    let out = f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    assert_eq!(out.evicted_keys.len(), 2);
    for sub in ["bin", "lib"] {
        let key = format!("pkgs/zlib/{sub}/1.3/1/x86_64/pkg-meta");
        assert!(f.evicted_mark(&key).is_some_and(|t| t.ends_with('Z')), "{key} marked");
        assert!(f.meta("zlib", sub, "1.3", 1).is_file(), "pkg-meta kept");
    }
    assert!(f.evicted_mark("pkgs/zlib/bin/1.3/2/x86_64/pkg-meta").is_none());

    let report = f.repo.validate().unwrap();
    assert_eq!(report.evicted_manifests, 2);
    assert_eq!(report.orphan_blobs.len(), 2, "both evicted payloads orphaned");

    // Eviction restarted their mtime: a day's window keeps them.
    assert_eq!(f.repo.gc(Duration::from_secs(86_400)).unwrap().deleted, 0);
    f.repo.gc(Duration::ZERO).unwrap();
    assert!(!f.blob(b"z1-bin").exists() && !f.blob(b"z1-lib").exists());
    assert!(f.blob(b"z2-bin").is_file());

    let report = f.repo.validate().unwrap();
    assert!(report.missing_blobs.is_empty(), "an evicted payload is not missing");
}

#[test]
fn evict_refuses_a_current_build_and_writes_nothing() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[("zlib", "1.3", 1)]);
    let before = f.targets_version();
    let err = f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap_err();
    assert!(matches!(err, Error::EvictCurrent { .. }), "{err}");
    assert_eq!(err.to_string(), "pkgs/zlib/bin/1.3/1/x86_64/pkg-meta is in the current set; a current build is never evicted");
    assert_eq!(f.targets_version(), before);
    assert!(f.evicted_mark("pkgs/zlib/bin/1.3/1/x86_64/pkg-meta").is_none());
}

#[test]
fn evict_refuses_an_unknown_build_before_marking_any() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    let err = f
        .repo
        .evict(&f.signer, &[build("zlib", "1.3", 1), build("zlib", "9", 1)])
        .unwrap_err();
    assert!(matches!(err, Error::EvictNoMatch { .. }), "{err}");
    assert_eq!(err.to_string(), "no targets for build zlib 9-1 in archive.json");
    assert!(f.evicted_mark("pkgs/zlib/bin/1.3/1/x86_64/pkg-meta").is_none());
}

#[test]
fn evict_refuses_an_unsafe_name_or_version_and_writes_nothing() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    let before = f.targets_version();
    for bad in [build("../x", "1", 1), build("a", "1/2", 1), build("", "1", 1), build("zlib", "..", 1)] {
        // A valid build in the same call: the guard refuses before any mark.
        let err = f.repo.evict(&f.signer, &[build("zlib", "1.3", 1), bad.clone()]).unwrap_err();
        assert!(matches!(err, Error::UnsafePathComponent { .. }), "{bad}: {err}");
    }
    assert_eq!(f.targets_version(), before);
    assert!(f.evicted_mark("pkgs/zlib/bin/1.3/1/x86_64/pkg-meta").is_none());
}

#[test]
fn evicting_again_rolls_nothing() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    let before = f.targets_version();
    let out = f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    assert_eq!((out.evicted_keys.len(), out.already_evicted), (0, 1));
    assert_eq!(f.targets_version(), before);
}

#[test]
fn a_pin_back_to_an_evicted_build_roots_its_payload_again() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    // A roll pinning the evicted N-V-R, bypassing the dispatcher's check.
    f.publish("xz", "5", 1, OLD_KEY, &[("bin", b"x1")], &[("zlib", "1.3", 1), ("xz", "5", 1)]);

    let report = f.repo.validate().unwrap();
    assert_eq!(report.evicted_manifests, 0, "a current key is never evicted");
    assert!(report.orphan_blobs.is_empty(), "{:?}", report.orphan_blobs);
    f.repo.gc(Duration::ZERO).unwrap();
    assert!(f.blob(b"z1").is_file(), "the current payload survives gc");
}

#[test]
fn an_unreadable_archive_reads_as_nothing_evicted() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    std::fs::write(f.root().join(repo_server::ARCHIVE_FILE), b"{not json").unwrap();
    let report = f.repo.validate().unwrap();
    assert_eq!(report.evicted_manifests, 0);
    assert!(report.orphan_blobs.is_empty(), "every payload is rooted again");
}

#[test]
fn an_empty_repo_plans_nothing_and_protects_nothing() {
    let f = Fixture::new();
    assert!(f.repo.current_inputs(&["Sandcastle-Base"]).unwrap().is_empty());
    let err = f.repo.retention_plan(&RetentionPolicy::default(), &BTreeSet::new()).unwrap_err();
    assert!(matches!(err, Error::TufMetadataMissing { .. }), "{err}");
}

#[test]
fn evict_replaces_a_non_object_custom() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    let key = "pkgs/zlib/bin/1.3/1/x86_64/pkg-meta";
    let mut archive = f.archive();
    archive["targets"][key]["custom"] = serde_json::Value::from("x");
    std::fs::write(f.root().join(repo_server::ARCHIVE_FILE), serde_json::to_vec(&archive).unwrap()).unwrap();
    let out = f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    assert_eq!(out.evicted_keys, [key]);
    assert!(f.archive()["targets"][key]["custom"].is_object());
    assert!(f.evicted_mark(key).is_some());
}

#[test]
fn a_payload_a_live_build_shares_survives_gc() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"same")], &[]);
    f.publish("zlib", "1.3", 2, NEW_KEY, &[("bin", b"same")], &[("zlib", "1.3", 2)]);
    f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    f.repo.gc(Duration::ZERO).unwrap();
    assert!(f.blob(b"same").is_file());
}

#[test]
fn republishing_an_evicted_build_clears_the_mark() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, NEW_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    f.repo.gc(Duration::ZERO).unwrap();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[("zlib", "1.3", 2)]);
    assert!(f.evicted_mark("pkgs/zlib/bin/1.3/1/x86_64/pkg-meta").is_none());
    assert!(f.blob(b"z1").is_file());
}

#[test]
fn an_evicted_build_record_stops_rooting_its_inputs() {
    let f = Fixture::new();
    f.publish("dep", "1", 1, NEW_KEY, &[("bin", b"dep-1")], &[]);
    f.publish("dep", "1", 2, NEW_KEY, &[("bin", b"dep-2")], &[("dep", "1", 2)]);
    f.publish("app", "1", 1, NEW_KEY, &[("bin", b"app-1")], &[("dep", "1", 2)]);
    f.publish("app", "1", 2, NEW_KEY, &[("bin", b"app-2")], &[("dep", "1", 2), ("app", "1", 2)]);
    let dep1 = sha256_hex(b"dep-1");
    f.attest(("app", "1", 1), &["bin"], 1, "Buildroot-6.4", &[("Sandcastle-Base", &dep1)]);

    // dep-1 is superseded but app-1's record still takes it as an input.
    f.repo.evict(&f.signer, &[build("dep", "1", 1)]).unwrap();
    f.repo.gc(Duration::ZERO).unwrap();
    assert!(f.blob(b"dep-1").is_file(), "a live record roots its input");

    f.repo.evict(&f.signer, &[build("app", "1", 1)]).unwrap();
    f.repo.gc(Duration::ZERO).unwrap();
    assert!(!f.blob(b"dep-1").exists(), "an evicted build's record roots nothing");
    let report = f.repo.validate().unwrap();
    assert_eq!(report.orphan_records.len(), 0, "the record stays: its stub does");
}

#[test]
fn plan_keeps_the_current_build_and_the_newest_k_and_goes_oldest_first() {
    let f = Fixture::new();
    for rel in 1..=5u32 {
        let payload = format!("z{rel}");
        f.publish("zlib", "1.3", rel, OLD_KEY, &[("bin", payload.as_bytes())], &[("zlib", "1.3", u64::from(rel))]);
        f.attest(("zlib", "1.3", rel), &["bin"], 1_000 + u64::from(rel), "Buildroot-4.5", &[]);
    }
    let policy = RetentionPolicy { keep: 2, ..Default::default() };
    let plan = f.repo.retention_plan(&policy, &BTreeSet::new()).unwrap();
    assert_eq!(names(&plan), ["zlib 1.3-1", "zlib 1.3-2"]);
    assert_eq!((plan.matched, plan.kept_newest), (4, 2));
    assert_eq!(plan.frees_blobs, 2);
    assert_eq!(plan.frees_bytes, 4);
}

#[test]
fn plan_selectors_are_anded() {
    let f = Fixture::new();
    f.publish("a", "1", 1, OLD_KEY, &[("bin", b"a1")], &[]);
    f.publish("a", "1", 2, NEW_KEY, &[("bin", b"a2")], &[]);
    f.publish("a", "1", 3, OLD_KEY, &[("bin", b"a3")], &[]);
    f.publish("a", "1", 9, NEW_KEY, &[("bin", b"a9")], &[("a", "1", 9)]);
    f.attest(("a", "1", 3), &["bin"], 10, "Buildroot-6.4", &[]);

    let old: BTreeSet<String> = [OLD_KEY.repeat(32)].into();
    let by_key = RetentionPolicy { signed_by: Some(old.clone()), ..Default::default() };
    let plan = f.repo.retention_plan(&by_key, &BTreeSet::new()).unwrap();
    assert_eq!(names(&plan), ["a 1-3", "a 1-1"], "oldest first: a stub-less build's mtime is newer than 1970");

    let key_and_bare = RetentionPolicy { signed_by: Some(old), without_provenance: true, ..Default::default() };
    let plan = f.repo.retention_plan(&key_and_bare, &BTreeSet::new()).unwrap();
    assert_eq!(names(&plan), ["a 1-1"]);

    let floor = RetentionPolicy { buildroot_below: Some(7), ..Default::default() };
    assert_eq!(names(&f.repo.retention_plan(&floor, &BTreeSet::new()).unwrap()), ["a 1-3"]);
    let floor = RetentionPolicy { buildroot_below: Some(6), ..Default::default() };
    assert!(f.repo.retention_plan(&floor, &BTreeSet::new()).unwrap().builds.is_empty());

    let before = RetentionPolicy { published_before: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(11)), ..Default::default() };
    assert_eq!(names(&f.repo.retention_plan(&before, &BTreeSet::new()).unwrap()), ["a 1-3"]);
}

#[test]
fn plan_skips_a_build_another_repo_takes_as_an_input() {
    let f = Fixture::new();
    f.publish("a", "1", 1, OLD_KEY, &[("bin", b"a1")], &[]);
    f.publish("a", "1", 2, OLD_KEY, &[("bin", b"a2")], &[]);
    f.publish("a", "1", 3, OLD_KEY, &[("bin", b"a3")], &[("a", "1", 3)]);
    let protected: BTreeSet<String> = [sha256_hex(b"a1")].into();
    let plan = f.repo.retention_plan(&RetentionPolicy::default(), &protected).unwrap();
    assert_eq!(names(&plan), ["a 1-2"]);
    assert_eq!(plan.kept_protected, 1);
}

#[test]
fn plan_stops_at_the_budget_and_skips_what_is_already_evicted() {
    let f = Fixture::new();
    for rel in 1..=4u32 {
        let payload = vec![b'x'; 10 * rel as usize];
        f.publish("a", "1", rel, OLD_KEY, &[("bin", &payload)], &[("a", "1", u64::from(rel))]);
        f.attest(("a", "1", rel), &["bin"], u64::from(rel), "Buildroot-4.5", &[]);
    }
    f.repo.evict(&f.signer, &[build("a", "1", 1)]).unwrap();
    let policy = RetentionPolicy { budget_bytes: Some(15), ..Default::default() };
    let plan = f.repo.retention_plan(&policy, &BTreeSet::new()).unwrap();
    assert_eq!(names(&plan), ["a 1-2"], "the build crossing the budget is the last");
    assert_eq!((plan.already_evicted, plan.over_budget), (1, 1));
    let policy = RetentionPolicy { budget_builds: Some(1), ..Default::default() };
    let plan = f.repo.retention_plan(&policy, &BTreeSet::new()).unwrap();
    assert_eq!((plan.builds.len(), plan.over_budget), (1, 1));
}

#[test]
fn a_shared_payload_frees_nothing_until_its_last_holder_goes() {
    let f = Fixture::new();
    f.publish("a", "1", 1, OLD_KEY, &[("bin", b"same"), ("doc", b"d1")], &[]);
    f.publish("a", "1", 2, OLD_KEY, &[("bin", b"same"), ("doc", b"d2")], &[]);
    f.publish("a", "1", 3, OLD_KEY, &[("bin", b"new")], &[("a", "1", 3)]);
    let plan = f.repo.retention_plan(&RetentionPolicy::default(), &BTreeSet::new()).unwrap();
    let freed: Vec<usize> = plan.builds.iter().map(|b| b.frees_blobs).collect();
    assert_eq!(freed, [1, 2], "the first frees its doc, the second its doc and the shared bin");
}

#[test]
fn a_local_input_frees_only_when_its_last_live_record_is_planned() {
    let f = Fixture::new();
    f.publish("dep", "1", 1, OLD_KEY, &[("bin", b"dep-1")], &[]);
    f.publish("dep", "1", 2, OLD_KEY, &[("bin", b"dep-2")], &[("dep", "1", 2)]);
    f.publish("app", "1", 1, OLD_KEY, &[("bin", b"app-1")], &[("dep", "1", 2)]);
    f.publish("app", "1", 2, OLD_KEY, &[("bin", b"app-2b"), ("lib", b"app-2l")], &[("dep", "1", 2)]);
    f.publish("app", "1", 3, OLD_KEY, &[("bin", b"app-3")], &[("dep", "1", 2), ("app", "1", 3)]);
    let dep1 = sha256_hex(b"dep-1");
    f.attest(("app", "1", 1), &["bin"], 1, "Sandcastle-Base", &[("Sandcastle-Base", &dep1)]);
    // Both subpackages share one record: it is live until both are planned.
    f.attest(("app", "1", 2), &["bin", "lib"], 2, "Sandcastle-Base", &[("Sandcastle-Base", &dep1)]);
    f.attest(("app", "1", 3), &["bin"], 3, "Sandcastle-Base", &[]);
    f.repo.evict(&f.signer, &[build("dep", "1", 1)]).unwrap();
    assert!(f.blob(b"dep-1").is_file(), "the live records root it");

    let one = RetentionPolicy { budget_builds: Some(1), ..Default::default() };
    let plan = f.repo.retention_plan(&one, &BTreeSet::new()).unwrap();
    assert_eq!(names(&plan), ["app 1-1"]);
    assert_eq!((plan.frees_blobs, plan.frees_bytes), (1, 5), "app 1-2's record still holds dep-1");

    let plan = f.repo.retention_plan(&RetentionPolicy::default(), &BTreeSet::new()).unwrap();
    assert_eq!(names(&plan), ["app 1-1", "app 1-2"]);
    let per: Vec<(usize, u64)> = plan.builds.iter().map(|b| (b.frees_blobs, b.frees_bytes)).collect();
    assert_eq!(per, [(1, 5), (3, 17)], "app 1-2 frees its two payloads and dep-1");

    let all: Vec<BuildId> = plan.builds.iter().map(|b| b.build.clone()).collect();
    f.repo.evict(&f.signer, &all).unwrap();
    let gc = f.repo.gc_plan(Duration::ZERO).unwrap();
    let data = gc.iter().find(|s| s.store == "data").unwrap();
    assert_eq!((data.reap, data.reap_bytes), (plan.frees_blobs, plan.frees_bytes));
    let mut reaped: Vec<&str> = data.items.iter().map(|i| i.sha256.as_str()).collect();
    reaped.sort_unstable();
    let mut want = [dep1.clone(), sha256_hex(b"app-1"), sha256_hex(b"app-2b"), sha256_hex(b"app-2l")];
    want.sort_unstable();
    assert_eq!(reaped, want.iter().map(String::as_str).collect::<Vec<_>>());
}

#[test]
fn current_inputs_name_only_the_asked_repos() {
    let f = Fixture::new();
    f.publish("app", "1", 1, NEW_KEY, &[("bin", b"app-1")], &[]);
    f.publish("app", "1", 2, NEW_KEY, &[("bin", b"app-2")], &[("app", "1", 2)]);
    f.attest(("app", "1", 1), &["bin"], 1, "Sandcastle-Base", &[("Sandcastle-Base", "old")]);
    f.attest(("app", "1", 2), &["bin"], 2, "Sandcastle-Base", &[("Sandcastle-Base", "b1"), ("Buildroot-7.4", "r1")]);
    let inputs = f.repo.current_inputs(&["Sandcastle-Base"]).unwrap();
    assert_eq!(inputs, ["b1".to_string()].into());
}

#[test]
fn a_gc_plan_names_what_it_would_reap() {
    let f = Fixture::new();
    f.publish("zlib", "1.3", 1, OLD_KEY, &[("bin", b"z1")], &[]);
    f.publish("zlib", "1.3", 2, OLD_KEY, &[("bin", b"z2")], &[("zlib", "1.3", 2)]);
    f.publish("xz", "5", 1, OLD_KEY, &[("bin", b"x1")], &[("zlib", "1.3", 2)]);
    f.publish("xz", "5", 2, OLD_KEY, &[("bin", b"x2")], &[("zlib", "1.3", 2), ("xz", "5", 2)]);
    f.attest(("xz", "5", 1), &["bin"], 1, "Buildroot-6.4", &[]);
    f.repo.evict(&f.signer, &[build("zlib", "1.3", 1)]).unwrap();
    f.repo.retract_package_nvra(&f.signer, "xz", "5", 1, "x86_64").unwrap();

    let plan = f.repo.gc_plan(Duration::ZERO).unwrap();
    let labels = |store: &str| -> Vec<String> {
        let s = plan.iter().find(|s| s.store == store).unwrap();
        assert_eq!(s.items.len(), s.reap, "{store}: one item per reaped blob");
        s.items.iter().map(|i| i.label.clone().unwrap_or_else(|| format!("? {}", i.sha256))).collect()
    };
    let mut data = labels("data");
    data.sort();
    assert_eq!(data[1], "zlib/bin 1.3-1 x86_64, evicted");
    assert!(data[0].starts_with("? "), "a retracted payload no record lists has no name: {data:?}");
    assert_eq!(labels("provenance"), ["record of xz 5-1, build xz-1"]);
}

#[test]
fn a_gc_plan_names_a_record_output_without_claiming_a_cause() {
    let f = Fixture::new();
    f.publish("xz", "5", 1, OLD_KEY, &[("bin", b"x1")], &[]);
    f.publish("xz", "5", 2, OLD_KEY, &[("bin", b"x2")], &[("xz", "5", 2)]);
    f.attest_outputs(("xz", "5", 1), &["bin"], 1, "Buildroot-6.4", &[], &[("bin", &sha256_hex(b"x1"))]);
    // The record also lists an output that was never published here.
    f.attest_outputs(("xz", "5", 2), &["bin"], 2, "Buildroot-6.4", &[], &[("bin", &sha256_hex(b"x2")), ("doc", &sha256_hex(b"xd"))]);
    let xd = repo_layout::data_path(f.root(), &sha256_hex(b"xd")).unwrap();
    std::fs::create_dir_all(xd.parent().unwrap()).unwrap();
    std::fs::write(&xd, b"xd").unwrap();
    f.repo.retract_package_nvra(&f.signer, "xz", "5", 1, "x86_64").unwrap();

    let plan = f.repo.gc_plan(Duration::ZERO).unwrap();
    let data = plan.iter().find(|s| s.store == "data").unwrap();
    let label = |payload: &[u8]| {
        let sha = sha256_hex(payload);
        data.items.iter().find(|i| i.sha256 == sha).and_then(|i| i.label.clone())
    };
    assert_eq!(label(b"x1").as_deref(), Some("xz/bin 5-1 x86_64, a record output"));
    assert_eq!(label(b"xd").as_deref(), Some("xz/doc 5-2 x86_64, a record output"));
}

#[test]
fn a_gc_plan_names_a_record_input_and_prefers_an_evicted_pkg_meta() {
    let f = Fixture::new();
    f.publish("dep", "1", 1, NEW_KEY, &[("bin", b"dep-1")], &[]);
    f.publish("tool", "1", 1, NEW_KEY, &[("bin", b"tool-1")], &[]);
    f.publish("dep", "1", 2, NEW_KEY, &[("bin", b"dep-2")], &[("dep", "1", 2)]);
    f.publish("tool", "1", 2, NEW_KEY, &[("bin", b"tool-2")], &[("dep", "1", 2), ("tool", "1", 2)]);
    f.publish("app", "1", 1, NEW_KEY, &[("bin", b"app-1")], &[("dep", "1", 2), ("tool", "1", 2)]);
    f.publish("app", "1", 2, NEW_KEY, &[("bin", b"app-2")], &[("dep", "1", 2), ("tool", "1", 2), ("app", "1", 2)]);
    let (dep1, tool1) = (sha256_hex(b"dep-1"), sha256_hex(b"tool-1"));
    f.attest(("app", "1", 1), &["bin"], 1, "Buildroot-6.4", &[("Sandcastle-Base", &dep1), ("Sandcastle-Base", &tool1)]);
    f.repo.retract_package_nvra(&f.signer, "tool", "1", 1, "x86_64").unwrap();
    f.repo.evict(&f.signer, &[build("dep", "1", 1), build("app", "1", 1)]).unwrap();

    let plan = f.repo.gc_plan(Duration::ZERO).unwrap();
    let data = plan.iter().find(|s| s.store == "data").unwrap();
    let label = |sha: &str| data.items.iter().find(|i| i.sha256 == sha).and_then(|i| i.label.clone());
    assert_eq!(label(&tool1).as_deref(), Some("dep/bin 1-1 x86_64 from Sandcastle-Base, an input of app 1-1"));
    assert_eq!(label(&dep1).as_deref(), Some("dep/bin 1-1 x86_64, evicted"), "the pkg-meta wins over the input");
}

/// xorshift64*: random publish histories without a proptest dependency.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    }
}

#[test]
fn random_histories_plan_what_gc_then_frees() {
    const POOL: [&[u8]; 6] = [b"p0", b"p1-", b"p2--", b"p3---", b"p4----", b"p5-----"];
    for seed in 1..=40u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let f = Fixture::new();
        let pkgs = ["a", "b", "c"];
        let mut pins: Vec<(&str, &str, u64)> = Vec::new();
        let mut published: Vec<(&str, u32, Vec<&[u8]>)> = Vec::new();
        for when in 0..1 + rng.below(6) {
            let name = pkgs[rng.below(3) as usize];
            let release = 1 + published.iter().filter(|(n, ..)| *n == name).count() as u32;
            let payloads: Vec<&[u8]> = (0..1 + rng.below(2)).map(|_| POOL[rng.below(6) as usize]).collect();
            let subs: Vec<(String, &[u8])> = payloads.iter().enumerate().map(|(i, p)| (format!("s{i}"), *p)).collect();
            let subs: Vec<(&str, &[u8])> = subs.iter().map(|(s, p)| (s.as_str(), *p)).collect();
            if !pins.iter().any(|(n, ..)| *n == name) || rng.below(3) > 0 {
                pins.retain(|(n, ..)| *n != name);
                pins.push((name, "1", u64::from(release)));
            }
            f.publish(name, "1", release, OLD_KEY, &subs, &pins);
            if rng.below(2) == 0 {
                let inputs: Vec<String> = published
                    .iter()
                    .flat_map(|(.., p)| p.iter())
                    .filter(|_| rng.below(2) == 0)
                    .map(|p| sha256_hex(p))
                    .collect();
                let inputs: Vec<(&str, &str)> = inputs.iter().map(|s| ("Sandcastle-Base", s.as_str())).collect();
                let stubbed: Vec<&str> = subs.iter().map(|(s, _)| *s).collect();
                f.attest((name, "1", release), &stubbed, when + 1, "Buildroot-6.4", &inputs);
            }
            published.push((name, release, payloads));
        }
        let policy = RetentionPolicy {
            keep: rng.below(3) as usize,
            budget_builds: (rng.below(2) == 0).then(|| 1 + rng.below(3) as usize),
            ..Default::default()
        };
        let ctx = format!("seed {seed}, pins {pins:?}, policy keep {} budget {:?}", policy.keep, policy.budget_builds);

        let plan = f.repo.retention_plan(&policy, &BTreeSet::new()).unwrap();
        for b in &plan.builds {
            let current = pins.iter().any(|(n, _, r)| *n == b.build.name && *r == b.build.release);
            assert!(!current, "{ctx}: planned current build {}", b.build);
        }
        let ids: Vec<BuildId> = plan.builds.iter().map(|b| b.build.clone()).collect();
        if !ids.is_empty() {
            f.repo.evict(&f.signer, &ids).unwrap();
        }
        let gc = f.repo.gc_plan(Duration::ZERO).unwrap();
        let data = gc.iter().find(|s| s.store == "data").unwrap();
        assert_eq!((data.reap, data.reap_bytes), (plan.frees_blobs, plan.frees_bytes), "{ctx}");
        if policy.budget_builds.is_none() {
            let again = f.repo.retention_plan(&policy, &BTreeSet::new()).unwrap();
            assert!(again.builds.is_empty(), "{ctx}: {:?}", names(&again));
        }
    }
}

#[test]
fn protected_inputs_match_the_full_or_short_name_across_repos() {
    let (a, b, c) = (Fixture::new(), Fixture::new(), Fixture::new());
    a.publish("app", "1", 1, NEW_KEY, &[("bin", b"app-1")], &[("app", "1", 1)]);
    a.attest(("app", "1", 1), &["bin"], 1, "Sandcastle-Base", &[("Sandcastle-Base", "full")]);
    b.publish("lib", "1", 1, NEW_KEY, &[("bin", b"lib-1")], &[("lib", "1", 1)]);
    b.attest(("lib", "1", 1), &["bin"], 1, "Base", &[("Base", "short"), ("Other", "no")]);
    let gone = c.root().join("never-published");
    let got = repo_server::protected_inputs("Sandcastle-Base", &[a.root(), b.root(), gone.as_path()]).unwrap();
    assert_eq!(got, ["full".to_string(), "short".to_string()].into());
}
