//! `pkg sbom`, and the sidecar `pkg compose --sbom` writes beside an artifact.

mod support;

use std::path::Path;
use std::process::{Command, Output};

use pkg_format::{Capability, Manifest, Namespace, ProvideAttrs};
use support::{pkg_bin, sha256_hex, write_manifest_canonical, write_payload_canonical};

fn manifest(name: &str, subpkg: &str, license: &str) -> Manifest {
    let mut m = support::fixture_manifest(name, "1.2");
    m.package.subpkg = subpkg.into();
    m.package.release = 3;
    m.license.spdx = license.into();
    m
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

    support::seed_installed(&state_root, &[app, zlib, tzdata]);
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
    let mut m = support::manifest_with_one_file("hello", "1.2", "/usr/bin/hello", content);
    m.license.spdx = "GPL-3.0-or-later".into();
    let (mut m, payload) = support::build_payload(m, "/usr/bin/hello", content);
    let trust_key = support::sign_in_place(&mut m);
    write_manifest_canonical(&repo_root, &m);
    write_payload_canonical(&repo_root, &m.payload.sha256, &payload);

    let (key_file, signer) = signing_key(tmp.path());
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
                "--sbom-version",
                "7",
                "--sbom-sign-key",
                key_file.to_str().unwrap(),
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
    assert_eq!(pkgs[0]["versionInfo"], "7", "the build's revision is the subject's");

    // Each document carries its own detached signature, checkable by key.
    for doc in [&spdx, &cdx] {
        let out = run(tmp.path(), &["sbom", "--verify", doc.to_str().unwrap(), "--trust-key", &signer]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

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

/// A key file in the `pkg keygen` format, and its public half as hex.
fn signing_key(dir: &Path) -> (std::path::PathBuf, String) {
    let path = dir.join("sbom.key");
    std::fs::write(&path, [9u8; 32]).unwrap();
    let public = pkg_sign::PrivateKey::from_bytes([9u8; 32]).public_key();
    (path, pkg_sign::encode_pubkey(&public))
}

#[test]
fn a_signed_document_verifies_and_an_edited_one_does_not() {
    let (state, t) = machine();
    let (key, signer) = signing_key(t.path());
    let base = t.path().join("host");
    let out = run(
        &state,
        &[
            "sbom",
            "--format",
            "spdx,cdx",
            "--output",
            base.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let spdx = t.path().join("host.spdx.json");
    let printed = stdout(&out);
    assert!(printed.contains("host.spdx.json.sig"), "{printed}");
    assert!(printed.contains("host.cdx.json.sig"), "{printed}");

    let verify = |doc: &Path, key: &str| {
        run(&state, &["sbom", "--verify", doc.to_str().unwrap(), "--trust-key", key])
    };
    // The signing key is the author the document names; nothing else is.
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&spdx).unwrap()).unwrap();
    assert_eq!(
        v["creationInfo"]["creators"].as_array().unwrap().last().unwrap(),
        &serde_json::json!(format!("Organization: ed25519:{signer}"))
    );
    let unsigned = json(&run(&state, &["sbom"]));
    assert_eq!(unsigned["creationInfo"]["creators"].as_array().unwrap().len(), 1, "the tool only");

    let ok = verify(&spdx, &signer);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert!(stdout(&ok).starts_with("signature valid: "), "{}", stdout(&ok));

    // Someone else's key is not this author.
    let other = pkg_sign::encode_pubkey(&pkg_sign::PrivateKey::from_bytes([1u8; 32]).public_key());
    let bad = verify(&spdx, &other);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("not a trusted key"));

    // One changed byte and the signature no longer covers what it says.
    let body = std::fs::read_to_string(&spdx).unwrap().replace("Zlib", "MIT ");
    std::fs::write(&spdx, body).unwrap();
    let bad = verify(&spdx, &signer);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("does not verify"));
}

#[test]
fn a_signature_needs_a_file_to_live_in() {
    let (state, t) = machine();
    let (key, _) = signing_key(t.path());
    let out = run(&state, &["sbom", "--sign-key", key.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--output"));
}

#[test]
fn verifying_takes_the_key_from_the_caller() {
    let (state, t) = machine();
    let doc = t.path().join("x.spdx.json");
    let out = run(&state, &["sbom", "--verify", doc.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--trust-key"));
}

/// Each committed transaction is a new revision of the installed set, so the
/// SBOM version rises with it while the document id stays content-derived.
#[test]
fn the_sbom_version_is_the_installed_sets_transaction() {
    let (state, _t) = machine();
    let first = json(&run(&state, &["sbom", "--format", "cyclonedx"]));
    let v1 = first["version"].as_u64().unwrap();
    support::seed_installed(&state, &[manifest("extra", "bin", "MIT")]);
    let second = json(&run(&state, &["sbom", "--format", "cyclonedx"]));
    assert!(second["version"].as_u64().unwrap() > v1, "{} then {}", v1, second["version"]);
    assert_ne!(first["serialNumber"], second["serialNumber"]);
    let spdx = json(&run(&state, &["sbom"]));
    assert_eq!(spdx["packages"][0]["versionInfo"], second["version"].to_string());
}

/// A manifest signed by `seed`'s key.
fn signed(name: &str, seed: u8) -> Manifest {
    let mut m = manifest(name, "bin", "MIT");
    let sk = pkg_sign::PrivateKey::from_bytes([seed; 32]);
    m.signature.public_key = pkg_sign::encode_pubkey(&sk.public_key());
    m.signature.value = pkg_sign::sign(&sk, &m).to_hex();
    m
}

/// A repos.d entry for a url repo whose pinned root enrolls `seed` as its
/// targets key. Nothing is fetched: the supplier is read from the anchor.
fn repos_dir_vouching_for(dir: &Path, seed: u8) -> std::path::PathBuf {
    repos_dir_vouching_with(dir, seed, "")
}

/// As [`repos_dir_vouching_for`], with `extra` appended to the drop-in.
fn repos_dir_vouching_with(dir: &Path, seed: u8, extra: &str) -> std::path::PathBuf {
    use pkg_tuf::{RoleName, Root, Signer};
    let key = Signer::new(pkg_sign::PrivateKey::from_bytes([seed; 32])).unwrap();
    let mut r = Root::new(1, "2099-01-01T00:00:00Z".into());
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, &key).unwrap();
    }
    let anchor = dir.join("vouch.root.json");
    std::fs::write(&anchor, key.sign_role(r).unwrap().to_json_bytes().unwrap()).unwrap();
    let repos = dir.join("repos.d");
    std::fs::create_dir_all(&repos).unwrap();
    std::fs::write(
        repos.join("10-vouch.toml"),
        format!(
            "name = \"Vouch\"\nurl = \"https://repo.example.invalid/Vouch/\"\ntuf_root = \"{}\"\n{extra}",
            anchor.display()
        ),
    )
    .unwrap();
    repos
}

/// The producer is the repo whose root enrolled the signing key, by URL; a
/// key no configured repo vouches for credits nobody, and says whose it is.
#[test]
fn the_supplier_is_the_repo_whose_chain_enrolled_the_signer() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    support::seed_installed(&state, &[signed("ours", 5), signed("theirs", 6)]);
    let repos = repos_dir_vouching_for(tmp.path(), 5);
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos)
        .arg("--config")
        .arg(support::empty_config())
        .arg("--state-root")
        .arg(&state)
        .env("SOURCE_DATE_EPOCH", "1")
        .args(["sbom"])
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v = json(&out);
    let pkg = |n: &str| {
        v["packages"].as_array().unwrap().iter().find(|p| p["name"] == n).cloned().unwrap()
    };
    assert_eq!(pkg("ours/bin")["supplier"], "Organization: https://repo.example.invalid/Vouch");
    assert_eq!(pkg("theirs/bin")["supplier"], "NOASSERTION");
    let theirs = pkg_sign::encode_pubkey(&pkg_sign::PrivateKey::from_bytes([6; 32]).public_key());
    assert_eq!(pkg("theirs/bin")["comment"], format!("signed by ed25519 key {theirs}"));
}

/// An OCI image carries its SBOMs where scanners look: a referrer per format
/// whose subject is the image, and with a key, the DSSE envelope as a
/// referrer of that, so a reader of the SBOM is never handed an envelope.
#[test]
fn an_oci_image_carries_its_sboms_as_referrers() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let content = b"hello\n";
    let m = support::manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content);
    let (mut m, payload) = support::build_payload(m, "/usr/bin/hello", content);
    let trust_key = support::sign_in_place(&mut m);
    write_manifest_canonical(&repo_root, &m);
    write_payload_canonical(&repo_root, &m.payload.sha256, &payload);
    let (key_file, _) = signing_key(tmp.path());
    let img = tmp.path().join("img");
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["--repo", repo_root.to_str().unwrap(), "compose", "oci"])
        .args(["--output", img.to_str().unwrap(), "--closure", "hello", "--trust-key", &trust_key])
        .args(["--sbom", "spdx,cyclonedx", "--sbom-sign-key", key_file.to_str().unwrap()])
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let read = |p: &Path| -> serde_json::Value { serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap() };
    let blob = |d: &serde_json::Value| img.join("blobs/sha256").join(d.as_str().unwrap().trim_start_matches("sha256:"));
    let index = read(&img.join("index.json"));
    let manifests = index["manifests"].as_array().unwrap();
    let image = &manifests[0];
    assert!(image.get("artifactType").is_none());
    let of_type = |t: &str| manifests.iter().filter(|d| d["artifactType"] == t).collect::<Vec<_>>();

    for (ty, sidecar) in [
        ("application/spdx+json", "img.spdx.json"),
        ("application/vnd.cyclonedx+json", "img.cdx.json"),
    ] {
        let refs = of_type(ty);
        assert_eq!(refs.len(), 1, "{ty}");
        let m = read(&blob(&refs[0]["digest"]));
        assert_eq!(m["subject"]["digest"], image["digest"]);
        // The referrer's layer is the sidecar, byte for byte.
        assert_eq!(std::fs::read(blob(&m["layers"][0]["digest"])).unwrap(), std::fs::read(tmp.path().join(sidecar)).unwrap());
    }
    let envs = of_type("application/vnd.dsse.envelope.v1+json");
    assert_eq!(envs.len(), 2, "one envelope per signed document");
    let sbom_digests: Vec<_> = manifests.iter().filter(|d| d["artifactType"].as_str().is_some_and(|t| !t.contains("dsse"))).map(|d| d["digest"].clone()).collect();
    for e in envs {
        let m = read(&blob(&e["digest"]));
        assert!(sbom_digests.contains(&m["subject"]["digest"]), "an envelope's subject is its SBOM");
        let env = read(&blob(&m["layers"][0]["digest"]));
        assert!(env["payloadType"].as_str().unwrap().starts_with("application/"));
        assert_eq!(env["signatures"].as_array().unwrap().len(), 1);
    }
}

/// Two composes of one closure, seconds apart and with no
/// SOURCE_DATE_EPOCH, write the same image and the same signed SBOMs, byte
/// for byte: nothing in them reads the clock.
#[test]
fn an_oci_image_and_its_sboms_reproduce_seconds_apart() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let content = b"hello\n";
    let m = support::manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content);
    let (mut m, payload) = support::build_payload(m, "/usr/bin/hello", content);
    let trust_key = support::sign_in_place(&mut m);
    write_manifest_canonical(&repo_root, &m);
    write_payload_canonical(&repo_root, &m.payload.sha256, &payload);
    let (key_file, _) = signing_key(tmp.path());

    let compose = |dir: &str| {
        let out_dir = tmp.path().join(dir);
        std::fs::create_dir_all(&out_dir).unwrap();
        let img = out_dir.join("img");
        let out = Command::new(pkg_bin())
            .env_remove("SOURCE_DATE_EPOCH")
            .arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .args(["--repo", repo_root.to_str().unwrap(), "compose", "oci"])
            .args(["--output", img.to_str().unwrap(), "--closure", "hello", "--trust-key", &trust_key])
            .args(["--sbom", "spdx,cyclonedx", "--sbom-sign-key", key_file.to_str().unwrap(), "--licenses"])
            .output()
            .expect("spawn pkg");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let mut files = std::collections::BTreeMap::new();
        let mut todo = vec![out_dir.clone()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    todo.push(p);
                } else {
                    let rel = p.strip_prefix(&out_dir).unwrap().display().to_string();
                    files.insert(rel, std::fs::read(&p).unwrap());
                }
            }
        }
        files
    };
    let first = compose("a");
    for want in ["img.spdx.json", "img.spdx.json.sig", "img.cdx.json", "img.cdx.json.sig", "img/index.json"] {
        assert!(first.contains_key(want), "{want} missing: {:?}", first.keys().collect::<Vec<_>>());
    }
    std::thread::sleep(std::time::Duration::from_secs(5));
    let second = compose("b");
    assert_eq!(first.keys().collect::<Vec<_>>(), second.keys().collect::<Vec<_>>());
    for (path, bytes) in &first {
        assert!(bytes == &second[path], "{path} differs between two composes of one closure");
    }
}

/// A mirror is fetched from, never credited: the drop-in's canonical_url and
/// supplier name the publisher, in both formats.
#[test]
fn a_mirror_credits_its_canonical_url_and_supplier() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    support::seed_installed(&state, &[signed("ours", 5)]);
    let repos = repos_dir_vouching_with(
        tmp.path(),
        5,
        "canonical_url = \"https://public.example.invalid/Vouch/\"\nsupplier = \"The Example Project\"\n",
    );
    let run = |format: &str| {
        let out = Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(&repos)
            .arg("--config")
            .arg(support::empty_config())
            .arg("--state-root")
            .arg(&state)
            .env("SOURCE_DATE_EPOCH", "1")
            .args(["sbom", "--format", format])
            .output()
            .expect("spawn pkg");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(!body.contains("repo.example.invalid"), "the mirror leaked: {body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()
    };
    let spdx = run("spdx");
    let p = spdx["packages"].as_array().unwrap().iter().find(|p| p["name"] == "ours/bin").unwrap();
    assert_eq!(p["supplier"], "Organization: The Example Project");
    assert!(p["comment"].as_str().unwrap().ends_with("enrolled by https://public.example.invalid/Vouch"));
    let cdx = run("cyclonedx");
    let c = cdx["components"].as_array().unwrap().iter().find(|c| c["name"] == "ours/bin").unwrap();
    assert_eq!(c["supplier"]["name"], "The Example Project");
    assert_eq!(c["supplier"]["url"][0], "https://public.example.invalid/Vouch");
}
