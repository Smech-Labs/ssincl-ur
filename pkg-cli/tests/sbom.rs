//! `pkg sbom`, and the sidecar `pkg compose --sbom` writes beside an artifact.

mod support;

use std::path::Path;
use std::process::{Command, Output};

use pkg_format::{
    Capability, Deps, Drops, FileEntry, License, Manifest, MultiInstallable, Namespace,
    PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
};
use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn manifest(name: &str, subpkg: &str, license: &str) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: "1.2".into(),
            release: 3,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: sha256_hex(format!("{name}/{subpkg}").as_bytes()),
            size: 4096,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: license.into(), files: vec![] },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/marker"),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn cap(s: &str) -> Capability {
    let (ns, n) = s.split_once(':').unwrap();
    Capability::new(Namespace::new(ns).unwrap(), n)
}

/// app/bin requires libz.so.1, which zlib/lib provides; tzdata/data carries
/// the SPDX escape hatch. Returns (state_root, tempdir guard).
fn machine() -> (std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();

    let mut app = manifest("app", "bin", "Apache-2.0 OR MIT");
    app.deps.requires.insert(cap("soname:libz.so.1"), "*".into());
    let mut zlib = manifest("zlib", "lib", "Zlib");
    zlib.deps.provides.insert(cap("soname:libz.so.1"), ProvideAttrs::default());
    let tzdata = manifest("tzdata", "data", "LicenseRef-public-domain");

    let mut state = pkg_state::open(&state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    for m in [&app, &zlib, &tzdata] {
        tx.add(m.clone()).unwrap();
    }
    tx.commit().unwrap();
    (state_root, tmp)
}

fn run(state_root: &Path, args: &[&str]) -> Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .arg("--state-root")
        .arg(state_root)
        // Pinned so two runs of a report are comparable; the compose path
        // pins its own.
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .args(args)
        .output()
        .expect("spawn pkg")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(o)).expect("valid json")
}

#[test]
fn the_installed_set_becomes_an_spdx_document() {
    let (state, _t) = machine();
    let out = run(&state, &["sbom"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v = json(&out);
    assert_eq!(v["spdxVersion"], "SPDX-2.3");
    assert_eq!(v["name"], "installed-system");
    assert_eq!(v["creationInfo"]["created"], "2023-11-14T22:13:20Z");
    // Three packages plus the subject they are contained by.
    let pkgs = v["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 4);
    let zlib = pkgs.iter().find(|p| p["name"] == "zlib/lib").expect("zlib");
    assert_eq!(zlib["versionInfo"], "1.2-3");
    assert_eq!(zlib["licenseDeclared"], "Zlib");
    assert_eq!(zlib["checksums"][0]["algorithm"], "SHA256");
    assert_eq!(
        zlib["externalRefs"][0]["referenceLocator"],
        "pkg:rpm/ur/zlib@1.2-3?arch=x86_64&subpkg=lib"
    );
}

/// The capability graph is the dependency relationship the minimum elements
/// ask for: app requires a soname zlib provides, and that has to reach the
/// document as an edge rather than being left to a reader to infer.
#[test]
fn a_capability_edge_becomes_a_dependency_relationship() {
    let (state, _t) = machine();
    let v = json(&run(&state, &["sbom"]));
    let deps: Vec<_> = v["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["relationshipType"] == "DEPENDS_ON")
        .collect();
    assert_eq!(deps.len(), 1, "{deps:?}");
    assert!(deps[0]["spdxElementId"].as_str().unwrap().contains("app-bin"));
    assert!(deps[0]["relatedSpdxElement"].as_str().unwrap().contains("zlib-lib"));
}

#[test]
fn an_unidentified_licence_is_declared_rather_than_dropped() {
    let (state, _t) = machine();
    let v = json(&run(&state, &["sbom"]));
    let e = v["hasExtractedLicensingInfos"].as_array().unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["licenseId"], "LicenseRef-public-domain");
    assert_eq!(e[0]["extractedText"], "NOASSERTION");
}

#[test]
fn cyclonedx_describes_the_same_set() {
    let (state, _t) = machine();
    let v = json(&run(&state, &["sbom", "--format", "cyclonedx"]));
    assert_eq!(v["bomFormat"], "CycloneDX");
    assert_eq!(v["specVersion"], "1.6");
    assert!(v["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(v["components"].as_array().unwrap().len(), 3);
    assert_eq!(v["metadata"]["component"]["type"], "operating-system");
    let app = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "app/bin")
        .unwrap();
    assert_eq!(app["licenses"][0]["expression"], "Apache-2.0 OR MIT");
}

/// The point of the content-derived identifier: the same set renders the same
/// bytes, so a document can be signed, diffed and republished meaningfully.
#[test]
fn the_same_set_renders_the_same_bytes_twice() {
    let (state, _t) = machine();
    for format in ["spdx", "cyclonedx"] {
        let a = stdout(&run(&state, &["sbom", "--format", format]));
        let b = stdout(&run(&state, &["sbom", "--format", format]));
        assert_eq!(a, b, "{format} did not reproduce");
    }
}

#[test]
fn a_named_subject_is_the_operators_to_state() {
    let (state, _t) = machine();
    let v = json(&run(&state, &["sbom", "--name", "build-host-1"]));
    assert_eq!(v["name"], "build-host-1");
    // And it reaches the CycloneDX metadata component too.
    let v = json(&run(&state, &["sbom", "--format", "cdx", "--name", "build-host-1"]));
    assert_eq!(v["metadata"]["component"]["name"], "build-host-1");
}

#[test]
fn two_formats_on_one_stream_are_refused_but_two_files_are_fine() {
    let (state, t) = machine();
    let out = run(&state, &["sbom", "--format", "spdx,cyclonedx"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot share one stream"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let base = t.path().join("out/system");
    let out = run(
        &state,
        &["sbom", "--format", "spdx,cyclonedx", "--output", base.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(base.with_file_name("system.spdx.json").is_file());
    assert!(base.with_file_name("system.cdx.json").is_file());
}

#[test]
fn one_format_writes_the_path_it_was_given() {
    let (state, t) = machine();
    let path = t.path().join("exactly-this.json");
    let out = run(&state, &["sbom", "--output", path.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["spdxVersion"], "SPDX-2.3");
}

#[test]
fn an_unknown_format_names_the_ones_that_exist() {
    let (state, _t) = machine();
    let out = run(&state, &["sbom", "--format", "swid"]);
    assert!(!out.status.success());
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("swid"), "{e}");
    assert!(e.contains("spdx, cyclonedx"), "{e}");
}

/// A composed artifact carries its own document, built from the closure that
/// produced it rather than from a scan of the tree.
#[test]
fn compose_root_writes_a_sidecar_for_the_closure_it_composed() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let target = tmp.path().join("rootfs");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"#!/bin/sh\necho hi\n";
    let mut m = manifest("hello", "bin", "GPL-3.0-or-later");
    m.files = vec![FileEntry::Regular(RegularFile {
        path: "/usr/bin/hello".into(),
        mode: 0o755,
        sha256: sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    let (mut m, payload) = support::build_payload(m, "/usr/bin/hello", content);
    let trust_key = support::sign_in_place(&mut m);
    write_manifest_canonical(&repo_root, &m);
    write_payload_canonical(&repo_root, &m.payload.sha256, &payload);

    let compose = |target: &std::path::Path, sde: Option<&str>| {
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .arg("--config")
            .arg(support::empty_config())
            .args([
                "--repo",
                repo_root.to_str().unwrap(),
                "compose",
                "root",
                "--output",
                target.to_str().unwrap(),
                "--closure",
                "hello",
                "--trust-key",
                &trust_key,
                "--sbom",
                "spdx,cyclonedx",
                "--licenses",
            ]);
        match sde {
            Some(v) => cmd.env("SOURCE_DATE_EPOCH", v),
            None => cmd.env_remove("SOURCE_DATE_EPOCH"),
        };
        cmd.output().expect("spawn pkg")
    };
    let out = compose(&target, None);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let spdx = target.with_file_name("rootfs.spdx.json");
    let cdx = target.with_file_name("rootfs.cdx.json");
    assert!(spdx.is_file(), "no spdx sidecar: {}", String::from_utf8_lossy(&out.stdout));
    assert!(cdx.is_file(), "no cyclonedx sidecar");

    let lic = target.with_file_name("rootfs.licenses.json");
    assert!(lic.is_file(), "no licence report");
    let l: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&lic).unwrap()).unwrap();
    assert_eq!(l["schema"], 1);
    assert_eq!(l["subject"], "fhs");
    assert_eq!(l["name"], "rootfs");
    assert_eq!(l["totals"]["packages"], 1);
    assert_eq!(l["packages"][0]["declared"], "GPL-3.0-or-later");
    assert_eq!(l["licenses"][0]["id"], "GPL-3.0-or-later");
    // The report names where the text is, and does not carry the text.
    assert!(l["packages"][0]["text"].is_array());
    assert!(std::fs::read_to_string(&lic).unwrap().len() < 4096);

    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&spdx).unwrap()).unwrap();
    assert_eq!(v["name"], "rootfs");
    // Not the clock: a document shipping beside an artifact pins its
    // timestamp so the pair reproduces together.
    assert_eq!(v["creationInfo"]["created"], "1970-01-01T00:00:00Z");
    assert!(v["documentNamespace"].as_str().unwrap().contains("/fhs/"));
    let pkgs = v["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2, "subject plus one component");
    assert_eq!(pkgs[1]["name"], "hello/bin");
    assert_eq!(pkgs[1]["licenseDeclared"], "GPL-3.0-or-later");

    // A build that sets SOURCE_DATE_EPOCH gets that instant instead.
    let pinned = target.with_file_name("pinned");
    let out = compose(&pinned, Some("1700000000"));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(pinned.with_file_name("pinned.spdx.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(v["creationInfo"]["created"], "2023-11-14T22:13:20Z");
}

#[test]
fn two_repos_carrying_one_nvr_report_the_payload_that_was_selected() {
    let chosen = manifest("zlib", "lib", "Zlib");
    let mut other = chosen.clone();
    other.payload.sha256 = sha256_hex(b"a rebuild in another repo");
    let mut idx = pkg_resolve::RepoIndex::new();
    idx.insert(chosen.clone());
    idx.insert(other);
    let closure = pkg_resolve::Closure {
        install: vec![pkg_resolve::Selected::from_manifest(&chosen)],
        ..Default::default()
    };
    let got = pkg_cli::cmd::sbom::collect_closure(&closure, &idx).expect("collect");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1.payload.sha256, chosen.payload.sha256);
}
