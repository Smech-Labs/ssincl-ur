//! compose-oci behavior tests.
//!
//! Everything here runs without a container runtime: the image layout is
//! checked structurally (blob filenames against their content digests,
//! index -> manifest -> config wiring, layer contents and modes) and for
//! reproducibility. Actually executing the image needs `crun`, which is
//! not yet packaged in this distribution; that gate lives outside these
//! tests.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Mutex;

use compose_core::{TriggerMode, compose};
use compose_oci::{OciArtifact, OciLayout, RepoIndex, open_at};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_resolve::{Closure, Selected};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
    fn insert(&self, sha256: impl Into<String>, bytes: Vec<u8>) {
        self.by_sha.lock().unwrap().insert(sha256.into(), bytes);
    }
}

impl compose_oci::PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let b = self
            .by_sha
            .lock()
            .unwrap()
            .get(sha256)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, format!("no payload {sha256}"))
            })?;
        Ok(Box::new(Cursor::new(b)))
    }
}

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

fn manifest_with(name: &str, files: &[(&str, &[u8], u32)]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: files
            .iter()
            .map(|(p, c, m)| {
                FileEntry::Regular(RegularFile {
                    path: (*p).into(),
                    mode: *m,
                    sha256: sha256_hex(c),
                    size: c.len() as u64,
                    uid: 0,
                    gid: 0,
                    build_id: None,
                })
            })
            .collect(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_payload(mut m: Manifest, files: &[(&str, &[u8], u32)]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    for (p, c, _) in files {
        let staged = staging.path().join(p.trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, c).unwrap();
    }
    let mut buf = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut buf).unwrap();
    m.payload.size = buf.len() as u64;
    m.payload.sha256 = sha256_hex(&buf);
    (m, buf)
}

/// A FIXED key, not `pkg_sign::generate()`.
///
/// The recorded package database carries each manifest verbatim, signature
/// included, and that database is inside the layer -- so a fresh keypair per
/// call would put fresh signature bytes in the image and the determinism tests
/// below would compare two genuinely different closures and rightly fail.
/// A real repo's published manifest carries one stable signature; this models
/// that.
fn sign(m: &mut Manifest) -> pkg_sign::PublicKey {
    let sk = pkg_sign::PrivateKey::from_bytes([7u8; 32]);
    let pk = sk.public_key();
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, m).to_hex();
    pk
}

const LIB: &str = "/usr/lib/libfoo.so.1";
const BIN: &str = "/usr/bin/foo-tool";

fn fixture() -> (Manifest, Vec<u8>, pkg_sign::PublicKey) {
    let files: &[(&str, &[u8], u32)] = &[
        (LIB, b"\x7fELF\x02\x01\x01\x00oci-fixture-lib", 0o644),
        (BIN, b"#!/bin/sh\necho hi\n", 0o755),
    ];
    let (m, payload) = build_payload(manifest_with("foo", files), files);
    let mut m = m;
    let pk = sign(&mut m);
    (m, payload, pk)
}

/// Compose the fixture into a fresh image layout under `dir`, returning
/// the layout path and the prebake trigger results.
fn compose_fixture(dir: &Path) -> (std::path::PathBuf, compose_core::TriggerResults) {
    compose_fixture_as(dir, OciArtifact::ImageLayout, "container-base.oci")
}

fn compose_fixture_as(
    dir: &Path,
    artifact: OciArtifact,
    output: &str,
) -> (std::path::PathBuf, compose_core::TriggerResults) {
    let out = try_compose_fixture_as(dir, artifact, output).expect("compose");
    (out.artifact, out.triggers)
}

fn try_compose_fixture_as(
    dir: &Path,
    artifact: OciArtifact,
    output: &str,
) -> Result<compose_core::CompositionOutput, compose_core::Error> {
    let (manifest, payload, pk) = fixture();
    let store = MapStore::default();
    store.insert(manifest.payload.sha256.clone(), payload);
    let sel = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };

    let stage_root = dir.join("container-base.staging");
    std::fs::create_dir_all(&stage_root).unwrap();
    let out_path = dir.join(output);

    let mut composer = open_at(&stage_root, &out_path, OciLayout::Merged, &repo, &store).unwrap();
    composer.artifact = artifact;
    compose(composer, closure, TriggerMode::Prebake, &repo, &[pk])
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn blob(layout: &Path, digest: &str) -> std::path::PathBuf {
    layout
        .join("blobs")
        .join("sha256")
        .join(digest.strip_prefix("sha256:").unwrap())
}

#[test]
fn compose_merged_writes_a_wired_image_layout_and_dispatches_prebake() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, triggers) = compose_fixture(tmp.path());

    assert_eq!(layout.extension().unwrap(), "oci");
    assert_eq!(
        read_json(&layout.join("oci-layout"))["imageLayoutVersion"],
        "1.0.0"
    );

    // index -> manifest -> config, each descriptor resolving to a real blob.
    let index = read_json(&layout.join("index.json"));
    assert_eq!(index["schemaVersion"], 2);
    let mdesc = &index["manifests"][0];
    assert_eq!(
        mdesc["annotations"]["org.opencontainers.image.ref.name"],
        "latest"
    );
    assert_eq!(mdesc["platform"]["os"], "linux");

    let manifest = read_json(&blob(&layout, mdesc["digest"].as_str().unwrap()));
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.oci.image.layer.v1.tar+zstd"
    );

    let config = read_json(&blob(
        &layout,
        manifest["config"]["digest"].as_str().unwrap(),
    ));
    assert_eq!(config["architecture"], "amd64");
    assert_eq!(config["rootfs"]["type"], "layers");
    // The descriptor names the compressed blob, the diff_id its tar.
    let ldigest = manifest["layers"][0]["digest"].as_str().unwrap();
    let tar = unzstd(&blob(&layout, ldigest));
    assert_eq!(
        config["rootfs"]["diff_ids"][0],
        format!("sha256:{}", sha256_hex(&tar))
    );
    assert_ne!(config["rootfs"]["diff_ids"][0], ldigest);

    // The fixture ships /usr/lib/libfoo.so.1, which matches the default
    // ldconfig rule. Assert dispatch, not exec success -- the sandbox
    // launcher may lack privileges here, but rule-match and dispatch is
    // what this backend owns.
    assert!(
        triggers
            .results
            .iter()
            .any(|r| r.rule_name.contains("ldconfig")),
        "prebake must dispatch ldconfig; got {:?}",
        triggers
            .results
            .iter()
            .map(|r| &r.rule_name)
            .collect::<Vec<_>>()
    );

    // The temp layer must not survive into the published layout.
    assert!(!layout.join(".layer.tar.zst.tmp").exists());
}

#[test]
fn every_blob_filename_equals_the_sha256_of_its_own_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(tmp.path());

    let dir = layout.join("blobs").join("sha256");
    let mut seen = 0;
    for ent in std::fs::read_dir(&dir).unwrap() {
        let path = ent.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(
            sha256_hex(&std::fs::read(&path).unwrap()),
            name,
            "blob {name} is not stored under its own digest"
        );
        seen += 1;
    }
    // Layer, config, manifest -- and nothing else.
    assert_eq!(seen, 3);
}

#[test]
fn the_same_closure_composes_to_the_same_digests() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let (la, _) = compose_fixture(a.path());
    let (lb, _) = compose_fixture(b.path());

    let ia = read_json(&la.join("index.json"));
    let ib = read_json(&lb.join("index.json"));
    assert_eq!(
        ia["manifests"][0]["digest"], ib["manifests"][0]["digest"],
        "two runs over one closure must name the same image"
    );
    assert_eq!(
        std::fs::read(la.join("index.json")).unwrap(),
        std::fs::read(lb.join("index.json")).unwrap()
    );
}

#[test]
fn the_layer_carries_the_staged_modes_and_normalizes_ownership() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(tmp.path());
    let digest = compose_oci::read_layer_digest(&layout).unwrap();

    let mut archive = tar::Archive::new(Cursor::new(unzstd(&blob(&layout, &digest))));
    let mut modes: BTreeMap<String, u32> = BTreeMap::new();
    for e in archive.entries().unwrap() {
        let e = e.unwrap();
        let h = e.header();
        assert_eq!(h.uid().unwrap(), 0, "ownership must be normalized");
        assert_eq!(h.gid().unwrap(), 0, "ownership must be normalized");
        assert_eq!(
            h.mtime().unwrap(),
            compose_core::STAGED_EPOCH_SECS,
            "every entry is dated prebake's epoch"
        );
        modes.insert(
            e.path().unwrap().to_string_lossy().into_owned(),
            h.mode().unwrap() & 0o7777,
        );
    }
    assert_eq!(modes.get("usr/bin/foo-tool"), Some(&0o755));
    assert_eq!(modes.get("usr/lib/libfoo.so.1"), Some(&0o644));
    // Parents are present and precede their children.
    let names: Vec<&String> = modes.keys().collect();
    assert!(names.iter().any(|n| n.as_str() == "usr/"));
}

#[test]
fn unpack_produces_a_runtime_bundle_with_config_and_rootfs() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(tmp.path());
    let digest = compose_oci::read_layer_digest(&layout).unwrap();

    let bundle_dir = tmp.path().join("bundle");
    compose_oci::bundle::unpack(
        &layout,
        &digest,
        &bundle_dir,
        &compose_oci::bundle::BundleSpec::default(),
    )
    .expect("unpack");

    let cfg = read_json(&bundle_dir.join("config.json"));
    assert_eq!(cfg["root"]["path"], "rootfs");
    assert_eq!(cfg["process"]["args"][0], "/bin/bash");
    assert!(
        cfg["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["type"] == "user"),
        "the default bundle is rootless"
    );

    let tool = bundle_dir.join("rootfs/usr/bin/foo-tool");
    assert_eq!(std::fs::read(&tool).unwrap(), b"#!/bin/sh\necho hi\n");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&tool).unwrap().permissions().mode() & 0o777,
        0o755,
        "the executable bit has to survive the round trip or nothing runs"
    );
}

#[test]
fn per_slice_layout_is_refused_by_name_rather_than_composed_as_merged() {
    let tmp = tempfile::tempdir().unwrap();
    let store = MapStore::default();
    let repo = RepoIndex::from_manifests([]);
    let err = open_at(
        &tmp.path().join("s"),
        &tmp.path().join("s.oci"),
        OciLayout::PerSlice,
        &repo,
        &store,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            compose_oci::Error::UnsupportedLayout(OciLayout::PerSlice)
        ),
        "got {err}"
    );
}

#[test]
fn an_output_inside_the_staging_tree_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let store = MapStore::default();
    let repo = RepoIndex::from_manifests([]);
    let staging = tmp.path().join("stage");
    let err = open_at(
        &staging,
        &staging.join("nested.oci"),
        OciLayout::Merged,
        &repo,
        &store,
    )
    .unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::OutputInsideStaging { .. }),
        "got {err}"
    );
}

#[test]
fn the_layer_carries_the_package_database() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(tmp.path());
    let digest = compose_oci::read_layer_digest(&layout).unwrap();

    let mut archive = tar::Archive::new(Cursor::new(unzstd(&blob(&layout, &digest))));
    let names: Vec<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();

    // Files alone are not packages. Without the recorded database the
    // container's own `pkg list` answers "(no packages)" for a system that
    // has every one of them on disk.
    assert!(
        names
            .iter()
            .any(|n| n.starts_with("var/lib/pkg/installed/")),
        "no package database in the layer; got {:?}",
        names
            .iter()
            .filter(|n| n.starts_with("var/"))
            .collect::<Vec<_>>()
    );
}

fn unzstd(path: &Path) -> Vec<u8> {
    zstd::decode_all(std::fs::File::open(path).unwrap()).unwrap()
}

fn gunzip(path: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut out)
        .unwrap();
    out
}

#[test]
fn a_rootfs_tarball_is_the_image_layer_tar_gzipped() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(&tmp.path().join("oci"));
    let (rootfs, triggers) =
        compose_fixture_as(&tmp.path().join("wsl"), OciArtifact::RootfsTarGz, "base.wsl");

    assert!(rootfs.is_file());
    let digest = compose_oci::read_layer_digest(&layout).unwrap();
    assert_eq!(
        gunzip(&rootfs),
        unzstd(&blob(&layout, &digest)),
        "the two shapes of one closure must carry the same tree"
    );
    assert!(triggers.results.iter().any(|r| r.rule_name.contains("ldconfig")));
    assert!(!tmp.path().join("wsl/.layer.tar.zst.tmp").exists());
}

#[test]
fn a_rootfs_tarball_is_byte_reproducible_with_a_pinned_gzip_header() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let (ra, _) = compose_fixture_as(a.path(), OciArtifact::RootfsTarGz, "base.wsl");
    let (rb, _) = compose_fixture_as(b.path(), OciArtifact::RootfsTarGz, "base.wsl");
    let bytes = std::fs::read(&ra).unwrap();
    assert_eq!(bytes, std::fs::read(&rb).unwrap());

    // RFC 1952: magic, CM, FLG (no FNAME), MTIME 0, XFL, OS 255.
    assert_eq!(&bytes[..4], &[0x1f, 0x8b, 8, 0]);
    assert_eq!(&bytes[4..8], &[0, 0, 0, 0]);
    assert_eq!(bytes[9], 255);
}

#[test]
fn a_rootfs_tarball_creates_its_parent_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let (rootfs, _) =
        compose_fixture_as(tmp.path(), OciArtifact::RootfsTarGz, "out/nested/base.wsl");
    assert!(rootfs.is_file());
}

fn index_naming(layout: &Path, manifest_digest: &str) {
    std::fs::create_dir_all(layout).unwrap();
    let index = serde_json::json!({"manifests": [{"digest": manifest_digest}]});
    std::fs::write(layout.join("index.json"), index.to_string()).unwrap();
}

#[test]
fn a_traversal_digest_is_refused_before_it_becomes_a_path() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("secret");
    std::fs::write(&secret, b"{\"layers\":[{\"digest\":\"x\"}]}").unwrap();
    let layout = tmp.path().join("a/b/c/layout");
    index_naming(&layout, "sha256:../../../../../secret");

    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(matches!(err, compose_oci::Error::BadDigest { .. }), "got {err}");

    let err = compose_oci::bundle::unpack(
        &layout,
        "sha256:../../../../../secret",
        &tmp.path().join("bundle"),
        &compose_oci::bundle::BundleSpec::default(),
    )
    .unwrap_err();
    assert!(matches!(err, compose_oci::Error::BadDigest { .. }), "got {err}");
    assert!(!tmp.path().join("bundle").exists());
}

#[test]
fn a_manifest_naming_a_malformed_layer_digest_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    let manifest = br#"{"layers":[{"digest":"sha256:/etc/shadow"}]}"#;
    let mdigest = format!("sha256:{}", sha256_hex(manifest));
    index_naming(&layout, &mdigest);
    std::fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
    std::fs::write(blob(&layout, &mdigest), manifest).unwrap();

    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(matches!(err, compose_oci::Error::BadDigest { .. }), "got {err}");
}

#[test]
fn unpack_refuses_a_layer_modified_after_compose() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(tmp.path());
    let digest = compose_oci::read_layer_digest(&layout).unwrap();
    let path = blob(&layout, &digest);
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&path, bytes).unwrap();

    let err = compose_oci::bundle::unpack(
        &layout,
        &digest,
        &tmp.path().join("bundle"),
        &compose_oci::bundle::BundleSpec::default(),
    )
    .unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::DigestMismatch { ref expected, .. } if *expected == digest),
        "got {err}"
    );
    assert!(!tmp.path().join("bundle/rootfs").exists());
}

fn layout_with_manifest(root: &Path, manifest: &[u8]) -> std::path::PathBuf {
    let layout = root.join("layout");
    let mdigest = format!("sha256:{}", sha256_hex(manifest));
    index_naming(&layout, &mdigest);
    std::fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
    std::fs::write(blob(&layout, &mdigest), manifest).unwrap();
    layout
}

#[test]
fn read_layer_digest_errors_on_an_index_with_no_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    std::fs::create_dir_all(&layout).unwrap();
    std::fs::write(layout.join("index.json"), br#"{"manifests":[]}"#).unwrap();
    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(err.to_string().contains("lists no manifest"), "got {err}");
}

#[test]
fn read_layer_digest_errors_on_a_manifest_with_no_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = layout_with_manifest(tmp.path(), br#"{"layers":[]}"#);
    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(err.to_string().contains("lists no layer"), "got {err}");
}

#[test]
fn read_layer_digest_errors_on_garbage_json() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    std::fs::create_dir_all(&layout).unwrap();
    std::fs::write(layout.join("index.json"), b"not json").unwrap();
    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Json { what: "image index", .. }),
        "got {err}"
    );

    let layout = layout_with_manifest(&tmp.path().join("m"), b"{\"layers\":");
    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Json { what: "image manifest", .. }),
        "got {err}"
    );
}

#[test]
fn read_layer_digest_and_unpack_error_on_a_missing_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    let missing = format!("sha256:{}", "0".repeat(64));
    index_naming(&layout, &missing);
    let err = compose_oci::read_layer_digest(&layout).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if path.ends_with("0".repeat(64))),
        "got {err}"
    );

    let err = compose_oci::bundle::unpack(
        &layout,
        &missing,
        &tmp.path().join("bundle"),
        &compose_oci::bundle::BundleSpec::default(),
    )
    .unwrap_err();
    assert!(matches!(err, compose_oci::Error::Io { .. }), "got {err}");
}

#[test]
fn read_layer_digest_errors_without_an_index() {
    let tmp = tempfile::tempdir().unwrap();
    let err = compose_oci::read_layer_digest(tmp.path()).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if path.ends_with("index.json")),
        "got {err}"
    );
}

/// An image layout around a hand-built tar, zstd-compressed as a layer and
/// named by its real digest.
fn layout_with_layer(root: &Path, tar: &[u8]) -> (std::path::PathBuf, String) {
    let layer = &zstd::encode_all(tar, 0).unwrap()[..];
    let ldigest = format!("sha256:{}", sha256_hex(layer));
    let manifest = serde_json::json!({"layers": [{"digest": ldigest}]}).to_string();
    let layout = layout_with_manifest(root, manifest.as_bytes());
    std::fs::write(blob(&layout, &ldigest), layer).unwrap();
    (layout, ldigest)
}

fn tar_of(entries: &[(&str, tar::EntryType, &[u8], &str)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, kind, data, link) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(*kind);
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        if !link.is_empty() {
            h.set_link_name(link).unwrap();
        }
        let raw = &mut h.as_old_mut().name;
        raw[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        b.append(&h, *data).unwrap();
    }
    b.into_inner().unwrap()
}

fn unpack_layer(root: &Path, layer: &[u8]) -> Result<std::path::PathBuf, compose_oci::Error> {
    let (layout, digest) = layout_with_layer(root, layer);
    compose_oci::bundle::unpack(
        &layout,
        &digest,
        &root.join("bundle"),
        &compose_oci::bundle::BundleSpec::default(),
    )
}

#[test]
fn an_unpack_failure_names_the_entry_it_failed_on() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[
        ("etc", tar::EntryType::Regular, b"x", ""),
        ("etc/passwd", tar::EntryType::Regular, b"root", ""),
    ]);
    let err = unpack_layer(tmp.path(), &layer).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if path.ends_with("rootfs/etc/passwd")),
        "got {err}"
    );
}

#[test]
fn a_truncated_layer_fails_to_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let mut layer = tar_of(&[("usr/big", tar::EntryType::Regular, &[7u8; 4096], "")]);
    layer.truncate(512 + 100);
    let err = unpack_layer(tmp.path(), &layer).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if path.ends_with("rootfs/usr/big")),
        "got {err}"
    );
}

#[test]
fn unpack_never_writes_outside_the_rootfs() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("victim"), b"original").unwrap();
    let victim_ino = std::fs::metadata(outside.join("victim")).unwrap().ino();

    let layers: [(&str, Vec<u8>); 4] = [
        (
            "dotdot",
            tar_of(&[("../../../../outside/victim", tar::EntryType::Regular, b"pwned", "")]),
        ),
        (
            "absolute-symlink",
            tar_of(&[
                ("link", tar::EntryType::Symlink, b"", outside.to_str().unwrap()),
                ("link/victim", tar::EntryType::Regular, b"pwned", ""),
            ]),
        ),
        (
            "relative-symlink",
            tar_of(&[
                ("link", tar::EntryType::Symlink, b"", "../../../../outside"),
                ("link/victim", tar::EntryType::Regular, b"pwned", ""),
            ]),
        ),
        (
            "hardlink",
            tar_of(&[("h", tar::EntryType::Link, b"", "../../../../outside/victim")]),
        ),
    ];
    for (what, layer) in layers {
        let root = tmp.path().join("case").join(what);
        let res = unpack_layer(&root, &layer);
        assert_eq!(
            root.join("bundle/rootfs/../../../../outside/victim").canonicalize().unwrap(),
            outside.join("victim").canonicalize().unwrap()
        );
        assert_eq!(
            std::fs::read(outside.join("victim")).unwrap(),
            b"original",
            "{what}: wrote outside the rootfs ({res:?})"
        );
        let h = root.join("bundle/rootfs/h");
        if let Ok(meta) = std::fs::metadata(&h) {
            assert_ne!(meta.ino(), victim_ino, "{what}: hardlinked an outside file");
        }
    }
}

#[test]
fn the_default_bundle_config_is_the_documented_runtime_spec() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let bundle = unpack_layer(tmp.path(), &tar_of(&[])).unwrap();
    let me = std::fs::metadata("/proc/self").unwrap();
    let expected = serde_json::json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": true,
            "user": {"uid": 0, "gid": 0},
            "args": ["/bin/bash"],
            "env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm"],
            "cwd": "/",
            "noNewPrivileges": true
        },
        "root": {"path": "rootfs", "readonly": false},
        "hostname": "ur-container",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc", "options": []},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
            {"destination": "/dev/pts", "type": "devpts", "source": "devpts",
             "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]},
            {"destination": "/dev/shm", "type": "tmpfs", "source": "shm",
             "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
            {"destination": "/sys", "type": "sysfs", "source": "sysfs",
             "options": ["nosuid", "noexec", "nodev", "ro"]},
            {"destination": "/run", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "nodev", "mode=755", "size=65536k"]}
        ],
        "linux": {
            "namespaces": [
                {"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}, {"type": "user"}
            ],
            "uidMappings": [{"containerID": 0, "hostID": me.uid(), "size": 1}],
            "gidMappings": [{"containerID": 0, "hostID": me.gid(), "size": 1}]
        }
    });
    assert_eq!(read_json(&bundle.join("config.json")), expected);
}

#[test]
fn recomposing_into_an_existing_layout_leaves_no_stale_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let (layout, _) = compose_fixture(tmp.path());
    let stale = layout.join("blobs/sha256").join("f".repeat(64));
    std::fs::write(&stale, b"a previous closure's layer").unwrap();
    std::fs::write(layout.join(".layer.tar.zst.tmp"), b"crashed mid-write").unwrap();

    let (again, _) = compose_fixture(tmp.path());
    assert_eq!(again, layout);
    assert!(!stale.exists());
    assert_eq!(std::fs::read_dir(layout.join("blobs/sha256")).unwrap().count(), 3);
    assert!(!layout.join(".layer.tar.zst.tmp").exists());
}

fn assert_nested_output_refused(staging: &Path, output: &Path) {
    let store = MapStore::default();
    let repo = RepoIndex::from_manifests([]);
    let err = open_at(staging, output, OciLayout::Merged, &repo, &store).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::OutputInsideStaging { .. }),
        "{} inside {}: got {err}",
        output.display(),
        staging.display()
    );
}

#[test]
fn a_nested_output_is_refused_however_it_is_spelled() {
    let tmp = tempfile::tempdir().unwrap();
    let staging = tmp.path().join("stage");
    std::fs::create_dir_all(&staging).unwrap();

    assert_nested_output_refused(&staging, &tmp.path().join("stage/../stage/img.oci"));
    assert_nested_output_refused(&staging, &tmp.path().join("stage/sub/../img.oci"));
    assert_nested_output_refused(&staging, &tmp.path().join("other/../stage/img.oci"));

    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&staging, &link).unwrap();
    assert_nested_output_refused(&staging, &link.join("img.oci"));
    assert_nested_output_refused(&link, &staging.join("img.oci"));

    let cwd = std::env::current_dir().unwrap();
    let up = "../".repeat(cwd.components().count() - 1);
    let relative = Path::new(&up).join(staging.strip_prefix("/").unwrap());
    assert_nested_output_refused(&relative, &staging.join("img.oci"));
    assert_nested_output_refused(&staging, &relative.join("img.oci"));
}

#[test]
fn a_sibling_output_whose_name_extends_the_staging_name_is_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let store = MapStore::default();
    let repo = RepoIndex::from_manifests([]);
    let staging = tmp.path().join("stage");
    std::fs::create_dir_all(&staging).unwrap();
    open_at(&staging, &tmp.path().join("stage.oci"), OciLayout::Merged, &repo, &store).unwrap();
    open_at(&staging, &tmp.path().join("stage/../out.oci"), OciLayout::Merged, &repo, &store)
        .unwrap();
}

#[test]
fn online_triggers_are_a_no_op_for_an_offline_backend() {
    use compose_core::Composer;
    let tmp = tempfile::tempdir().unwrap();
    let store = MapStore::default();
    let repo = RepoIndex::from_manifests([]);
    let staging = tmp.path().join("stage");
    std::fs::create_dir_all(staging.join("usr/lib")).unwrap();
    std::fs::write(staging.join("usr/lib/libfoo.so.1"), b"x").unwrap();
    let mut c = open_at(&staging, &tmp.path().join("o.oci"), OciLayout::Merged, &repo, &store).unwrap();
    let r = c.run_triggers(TriggerMode::Online).unwrap();
    assert!(r.results.is_empty());
}

#[test]
fn the_composer_debug_shows_its_paths_and_knobs() {
    let tmp = tempfile::tempdir().unwrap();
    let store = MapStore::default();
    let repo = RepoIndex::from_manifests([]);
    let out = tmp.path().join("o.oci");
    let c = open_at(&tmp.path().join("stage"), &out, OciLayout::Merged, &repo, &store).unwrap();
    assert_eq!(c.output_path(), out);
    let dbg = format!("{c:?}");
    for needle in ["OciComposer", "ImageLayout", "stage", "o.oci", "latest"] {
        assert!(dbg.contains(needle), "{dbg} lacks {needle}");
    }
}

#[test]
fn stale_blobs_that_cannot_be_cleared_fail_the_compose() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let held = dir.path().join("container-base.oci/blobs/held");
    std::fs::create_dir_all(&held).unwrap();
    std::fs::write(held.join("orphan"), b"x").unwrap();
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = try_compose_fixture_as(dir.path(), OciArtifact::ImageLayout, "container-base.oci");
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err(), "an orphan blob survived a compose that reported success");
}

#[test]
fn an_output_path_that_cannot_be_a_directory_fails_the_compose() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("taken.oci"), b"a file").unwrap();
    let r = try_compose_fixture_as(dir.path(), OciArtifact::ImageLayout, "taken.oci");
    assert!(r.is_err(), "composed an image layout over a regular file");

    std::fs::write(dir.path().join("wsl"), b"a file").unwrap();
    let r = try_compose_fixture_as(dir.path(), OciArtifact::RootfsTarGz, "wsl/rootfs.tar.gz");
    assert!(r.is_err(), "composed a rootfs tarball under a regular file");
}

fn unpack_into(root: &Path, layer: &[u8], bundle: &Path) -> Result<std::path::PathBuf, compose_oci::Error> {
    let (layout, digest) = layout_with_layer(root, layer);
    compose_oci::bundle::unpack(&layout, &digest, bundle, &compose_oci::bundle::BundleSpec::default())
}

#[test]
fn unpack_names_the_bundle_path_it_could_not_write() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("etc/os-release", tar::EntryType::Regular, b"ID=ur\n", "")]);

    let bundle = tmp.path().join("b1");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("rootfs"), b"").unwrap();
    let err = unpack_into(&tmp.path().join("l1"), &layer, &bundle).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if *path == bundle.join("rootfs")),
        "got {err}"
    );

    let bundle = tmp.path().join("b2");
    std::fs::create_dir_all(bundle.join("config.json")).unwrap();
    let err = unpack_into(&tmp.path().join("l2"), &layer, &bundle).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if *path == bundle.join("config.json")),
        "got {err}"
    );
}

#[test]
fn a_directory_entry_over_a_file_fails_to_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[
        ("opt", tar::EntryType::Regular, b"x", ""),
        ("opt", tar::EntryType::Directory, b"", ""),
    ]);
    let err = unpack_layer(tmp.path(), &layer).unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if path.ends_with("rootfs/opt")),
        "got {err}"
    );
}

#[test]
fn a_layer_blob_that_is_not_zstd_fails_to_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let garbage = b"not a zstd frame at all".repeat(40);
    let ldigest = format!("sha256:{}", sha256_hex(&garbage));
    let manifest = serde_json::json!({"layers": [{"digest": ldigest}]}).to_string();
    let layout = layout_with_manifest(tmp.path(), manifest.as_bytes());
    std::fs::write(blob(&layout, &ldigest), &garbage).unwrap();
    let err = compose_oci::bundle::unpack(
        &layout,
        &ldigest,
        &tmp.path().join("bundle"),
        &compose_oci::bundle::BundleSpec::default(),
    )
    .unwrap_err();
    assert!(
        matches!(err, compose_oci::Error::Io { ref path, .. } if *path == blob(&layout, &ldigest)),
        "got {err}"
    );
}
