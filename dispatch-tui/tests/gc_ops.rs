//! gc against repos published and retracted by the real repo-server writer.

mod common;

use common::sha256_hex;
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
    repo.retract_package_nvra(&signer, "ca-trust", "1.1.0", 1, "x86_64")
        .unwrap();
    let topo = topology(&root, None);
    Fx {
        _dir: dir,
        root,
        topo,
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
    plan.stores.iter().find(|s| s.store == "data").unwrap()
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
            young: 2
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
