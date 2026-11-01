//! gc against repos published and retracted by the real repo-server writer.

mod common;

use common::sha256_hex;
use pkg_format::provenance;
use dispatch_tui::error::Error;
use dispatch_tui::ops::gc::{self, DEFAULT_MIN_AGE};
use dispatch_tui::ops::topology::Topology;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const REPO: &str = "Sandcastle-Common";

struct Fx {
    _dir: tempfile::TempDir,
    root: PathBuf,
    topo: Topology,
    signer: pkg_tuf::Signer,
}

fn item(dir: &Path, subpkg: &str, version: &str) -> PublishItem {
    let payload = format!("{subpkg}-{version}").into_bytes();
    let sha = sha256_hex(&payload);
    let file = common::regular(&format!("/etc/ssl/{subpkg}"), 0o644, "11".repeat(32), 0);
    let mut m = common::manifest("ca-trust", subpkg, version, 1, sha.clone(), vec![file]);
    m.payload.size = payload.len() as u64;
    let payload_path = dir.join(format!("{subpkg}-{version}.pkg-data"));
    std::fs::write(&payload_path, &payload).unwrap();
    PublishItem {
        name: "ca-trust".into(),
        subpkg: subpkg.into(),
        version: version.into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

/// ca-trust 1.2.4-1 current and 1.1.0-1 retracted, so 1.1.0's two payloads
/// are orphans.
fn fixture() -> Fx {
    let fx = fixture_unretracted();
    retract_1_1_0(&fx);
    fx
}

fn retract_1_1_0(fx: &Fx) {
    Repo::open(&fx.root)
        .unwrap()
        .retract_package_nvra(&fx.signer, "ca-trust", "1.1.0", 1, "x86_64")
        .unwrap();
}

/// Both builds published, 1.2.4-1 current, nothing retracted yet.
fn fixture_unretracted() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repos").join(REPO);
    let (_, private) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(private).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let items: Vec<PublishItem> = ["1.1.0", "1.2.4"]
        .iter()
        .flat_map(|v| [item(dir.path(), "bin", v), item(dir.path(), "debug", v)])
        .collect();
    repo.publish_layer(&items, None, Some(&signer)).unwrap();
    let pins = PinSet {
        current: [(
            "ca-trust".to_string(),
            Nvr {
                version: "1.2.4".into(),
                release: 1,
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    repo.publish_layer(&[], Some(&pins), Some(&signer)).unwrap();
    let topo = topology(&root, None);
    Fx {
        _dir: dir,
        root,
        topo,
        signer,
    }
}

fn topology(root: &Path, url: Option<&str>) -> Topology {
    let url = url.map(|u| format!("url = \"{u}\"\n")).unwrap_or_default();
    toml::from_str(&format!(
        "[[stage_repos]]\nname = \"{REPO}\"\nroot = \"{}\"\n{url}",
        root.display()
    ))
    .unwrap()
}

fn blob(root: &Path, payload: &str) -> PathBuf {
    let sha = sha256_hex(payload.as_bytes());
    root.join("data").join(&sha[..2]).join(&sha[2..4]).join(sha)
}

fn age(path: &Path, by: Duration) {
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() - by).unwrap();
}

fn data(plan: &gc::Plan) -> &gc::Store {
    store(plan, "data")
}

fn store<'a>(plan: &'a gc::Plan, name: &str) -> &'a gc::Store {
    plan.stores.iter().find(|s| s.store == name).unwrap()
}

/// A content-addressed blob under `<store>/`, aged by `by`.
fn sharded(root: &Path, store: &str, bytes: &[u8], by: Duration) -> (String, PathBuf) {
    let sha = sha256_hex(bytes);
    let dir = root.join(store).join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(&sha);
    std::fs::write(&path, bytes).unwrap();
    age(&path, by);
    (sha, path)
}

/// A stub-less (retracted) 1.1.0 record pinning one MIT source and one
/// license reference, both aged past the default window.
fn retracted_record(root: &Path, published: u64, by: Duration) -> PathBuf {
    let old = DEFAULT_MIN_AGE * 2;
    let (src, _) = sharded(root, "sources", b"ca-trust-1.1.0.tar.xz", old);
    let (lic, _) = sharded(root, "license-refs", b"MIT text", old);
    let record = provenance::Record {
        buildroot: provenance::Header {
            kind: provenance::KIND.to_string(),
            schema: provenance::SCHEMA,
            build_id: "01TESTBUILDID".to_string(),
            registry: "buildroot".to_string(),
            registry_sha: String::new(),
            buildroot_repo: "Buildroot-1.1".to_string(),
            source_date_epoch: 0,
            published,
            env_fingerprint: String::new(),
            winning_probe: "make".to_string(),
            builder: "ur".into(),
            builder_version: "v0-test".into(),
            probe_policy_sha256: String::new(),
        },
        recipe: provenance::RecipeSection {
            name: "ca-trust".into(),
            version: "1.1.0".into(),
            release: 1,
            source_sha256: String::new(),
            recipe_bundle_sha256: None,
        },
        input: Vec::new(),
        output: Vec::new(),
        sources: vec![provenance::SourceEntry {
            name: "ca-trust-1.1.0.tar.xz".into(),
            sha256: src,
            spdx: "MIT".into(),
            verified_by: String::new(),
            key_fpr: String::new(),
            sig_created: None,
        }],
        license_ref: vec![provenance::LicenseRef {
            spdx: "MIT".into(),
            sha256: lic,
        }],
        signature: None,
    };
    sharded(root, "provenance", &record.signed_bytes(), by).1
}

#[test]
fn a_fresh_orphan_is_kept_by_the_window() {
    let fx = fixture();
    let plan = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap();
    assert_eq!(
        data(&plan),
        &gc::Store {
            store: "data".into(),
            reap: 0,
            reap_bytes: 0,
            young: 2,
            held: 0,
            items: Vec::new(),
        }
    );
    assert!(plan.is_empty());
}

#[test]
fn an_old_orphan_is_planned_then_reaped_and_current_payloads_stay() {
    let fx = fixture();
    let old = [blob(&fx.root, "bin-1.1.0"), blob(&fx.root, "debug-1.1.0")];
    for p in &old {
        age(p, DEFAULT_MIN_AGE * 2);
    }
    let plan = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap();
    assert_eq!(data(&plan).reap, 2);
    assert_eq!(data(&plan).young, 0);
    assert_eq!(plan.reap_bytes(), ("bin-1.1.0".len() + "debug-1.1.0".len()) as u64);
    assert!(old.iter().all(|p| p.exists()), "planning deletes nothing");

    let stats = gc::apply(&plan).unwrap();
    assert_eq!(stats.deleted, 2);
    assert!(old.iter().all(|p| !p.exists()));
    assert!(blob(&fx.root, "bin-1.2.4").exists());
    assert!(blob(&fx.root, "debug-1.2.4").exists());

    let again = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap();
    assert!(again.is_empty());
}

#[test]
fn a_payload_retracted_after_a_long_life_waits_out_the_floor() {
    let fx = fixture_unretracted();
    let old = [blob(&fx.root, "bin-1.1.0"), blob(&fx.root, "debug-1.1.0")];
    for p in &old {
        age(p, DEFAULT_MIN_AGE * 30);
    }
    retract_1_1_0(&fx);
    let plan = gc::plan(&fx.topo, REPO, gc::MIN_AGE_FLOOR).unwrap();
    assert_eq!((data(&plan).reap, data(&plan).young), (0, 2));
}

#[test]
fn a_referenced_payload_is_never_planned_however_old() {
    let fx = fixture();
    age(&blob(&fx.root, "bin-1.2.4"), DEFAULT_MIN_AGE * 100);
    let plan = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap();
    assert_eq!(data(&plan).reap, 0);
}

#[test]
fn an_unknown_repo_and_a_mirror_are_refused() {
    let fx = fixture();
    let e = gc::plan(&fx.topo, "Sandcastle-Nope", DEFAULT_MIN_AGE).unwrap_err();
    assert!(matches!(&e, Error::Refused { reason } if reason.contains(REPO)), "{e}");

    let mirror = topology(&fx.root, Some("https://example.org/repo"));
    let e = gc::plan(&mirror, REPO, DEFAULT_MIN_AGE).unwrap_err();
    assert!(matches!(&e, Error::Refused { reason } if reason.contains("mirror")), "{e}");
}

#[test]
fn an_unparseable_record_refuses_the_plan() {
    let fx = fixture();
    let sha = "ab".repeat(32);
    let dir = fx.root.join("provenance").join("ab").join("ab");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(&sha), b"not a record").unwrap();
    let e = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap_err();
    assert!(matches!(&e, Error::Refused { reason } if reason.contains("do not parse")), "{e}");
}

#[test]
fn min_age_parses_hours_and_days_and_holds_the_floor() {
    assert_eq!(gc::parse_min_age("24h").unwrap(), Duration::from_secs(86400));
    assert_eq!(gc::parse_min_age("7d").unwrap(), Duration::from_secs(7 * 86400));
    assert_eq!(gc::parse_min_age("2").unwrap(), Duration::from_secs(7200));
    assert_eq!(gc::parse_min_age("1h").unwrap(), gc::MIN_AGE_FLOOR);
    for bad in ["0h", "0d", "30m", "h", "", "-1h", "x"] {
        assert!(gc::parse_min_age(bad).is_err(), "{bad}");
    }
}

#[test]
fn every_store_is_tallied_and_apply_reaps_what_the_plan_counts() {
    let fx = fixture();
    let old = DEFAULT_MIN_AGE * 2;
    for p in [blob(&fx.root, "bin-1.1.0"), blob(&fx.root, "debug-1.1.0")] {
        age(&p, old);
    }
    // No published stamp, written two years ago: past the MIT window, so it reaps.
    let record = retracted_record(&fx.root, 0, Duration::from_secs(2 * 365 * 86400));
    let (_, stray_src) = sharded(&fx.root, "sources", b"stray.tar.xz", old);
    let (_, young_lic) = sharded(&fx.root, "license-refs", b"fresh text", Duration::ZERO);

    let plan = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap();
    assert_eq!(data(&plan).reap, 2);
    let sources = store(&plan, "sources");
    assert_eq!((sources.reap, sources.young), (1, 0), "the record still roots its own source");
    assert_eq!(sources.reap_bytes, b"stray.tar.xz".len() as u64);
    let lic = store(&plan, "license-refs");
    assert_eq!((lic.reap, lic.young), (0, 1));
    assert_eq!(store(&plan, "provenance").reap, 1);

    let stats = gc::apply(&plan).unwrap();
    assert_eq!(stats.deleted, plan.reap());
    assert!(!record.exists() && !stray_src.exists());
    assert!(young_lic.exists());
}

#[test]
fn a_record_inside_its_license_window_is_held_not_reaped() {
    let fx = fixture();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = retracted_record(&fx.root, now, DEFAULT_MIN_AGE * 2);
    let plan = gc::plan(&fx.topo, REPO, DEFAULT_MIN_AGE).unwrap();
    let records = store(&plan, "provenance");
    assert_eq!((records.reap, records.held), (0, 1));
    let stats = gc::apply(&plan).unwrap();
    assert_eq!(stats.deleted, plan.reap());
    assert!(record.exists());
}
