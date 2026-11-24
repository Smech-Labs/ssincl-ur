// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fs, path::PathBuf};

use pkg_format::{Capability, FileEntry, License, Manifest, PackageHeader, PayloadRef, RegularFile};
use sha2::{Digest, Sha256};
use smech_ur_spkg::{Input, export};
use spkg::{KeyPair, Limits, Policy, Reader};

const BUILT_BY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TARGET: &str = "x86_64-ssincl-linux-gnu";

struct Fixture {
    temp: tempfile::TempDir,
    sources: Vec<(PathBuf, PathBuf)>,
    trusted: pkg_sign::PublicKey,
}

impl Fixture {
    fn new(extra_dep: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let (trusted, signing) = pkg_sign::generate();
        let mut sources = Vec::new();
        for (subpkg, file, body, mode) in [
            ("bin", "/usr/bin/demo", b"demo payload".as_slice(), 0o755),
            ("data", "/usr/share/pkg-licenses/demo/COPYING", b"demo license text".as_slice(), 0o644),
        ] {
            let root = temp.path().join(subpkg);
            let path = root.join(file.trim_start_matches('/'));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
            let (uid, gid) = if subpkg == "bin" { (1234, 1235) } else { (0, 0) };
            let mut meta = Manifest {
                package: PackageHeader { name: "demo".into(), subpkg: subpkg.into(), version: "1.0.0".into(), release: 2, arch: "x86_64".into() },
                payload: PayloadRef { algorithm: "tar.zst".into(), size: 0, sha256: "00".repeat(32) },
                deps: Default::default(),
                drops: Default::default(),
                multi_installable: Default::default(),
                license: License { spdx: "MIT".into(), files: vec![] },
                meta: Default::default(),
                files: vec![FileEntry::Regular(RegularFile { path: file.into(), mode, size: body.len() as u64, sha256: hex::encode(Sha256::digest(body)), uid, gid, build_id: None })],
                signature: pkg_format::Signature { algorithm: "ed25519".into(), public_key: hex::encode(trusted.as_bytes()), value: "00".repeat(64) },
            };
            if subpkg == "data" {
                let share = root.join("usr/share/demo/assets.txt");
                fs::create_dir_all(share.parent().unwrap()).unwrap();
                fs::write(&share, b"ordinary data").unwrap();
                meta.files.push(FileEntry::Regular(RegularFile {
                    path: "/usr/share/demo/assets.txt".into(), mode: 0o644,
                    size: 13, sha256: hex::encode(Sha256::digest(b"ordinary data")),
                    ..RegularFile::default()
                }));
            }
            if extra_dep && subpkg == "bin" {
                meta.deps.requires.insert(Capability::soname("libc.so.6"), String::new());
            }
            let mut payload = Vec::new();
            pkg_payload::write_payload(&root, &meta, &mut payload).unwrap();
            meta.payload.sha256 = hex::encode(Sha256::digest(&payload));
            meta.payload.size = payload.len() as u64;
            meta.signature.value = pkg_sign::sign(&signing, &meta).to_hex();
            let manifest_path = root.join("pkg-meta");
            let payload_path = root.join("payload.tar.zst");
            fs::write(&manifest_path, pkg_format::write(&meta)).unwrap();
            fs::write(&payload_path, payload).unwrap();
            sources.push((manifest_path, payload_path));
        }
        Self { temp, sources, trusted }
    }

    fn inputs(&self) -> Vec<Input<'_>> {
        self.sources.iter().map(|(manifest, payload)| Input { manifest, payload }).collect()
    }
}

#[test]
fn splits_ur_data_license_texts_into_a_signed_v1_license_package() {
    let f = Fixture::new(false);
    let signer = KeyPair::generate().unwrap();
    let out = f.temp.path().join("out");
    let paths = export(&f.inputs(), &f.trusted, &signer, TARGET, BUILT_BY, &out).unwrap();
    assert_eq!(paths.len(), 3);
    let mut policy = Policy::default();
    policy.keys.add_public(&signer.public_line()).unwrap();
    let main = Reader::open(&out.join("demo-bin-1.0.0-2.x86_64.spkg"), &Limits::default(), &policy).unwrap();
    assert_eq!(main.control.requires[0].to_string(), "demo:license (= 1.0.0-2)");
    let content = main.files.iter().find(|f| f.path == "usr/bin/demo").unwrap();
    assert_eq!((content.mode, content.uid, content.gid), (0o755, 1234, 1235));
    assert_eq!(content.sha256.unwrap().as_slice(), Sha256::digest(b"demo payload").as_slice());
    let license = Reader::open(&out.join("demo-license-1.0.0-2.x86_64.spkg"), &Limits::default(), &policy).unwrap();
    assert!(license.files.iter().any(|f| f.path == "usr/share/package-licenses/demo/COPYING"));
    let data = Reader::open(&out.join("demo-data-1.0.0-2.x86_64.spkg"), &Limits::default(), &policy).unwrap();
    assert!(data.files.iter().any(|f| f.path == "usr/share/demo/assets.txt"));
    assert!(data.files.iter().all(|f| !f.path.contains("pkg-licenses")));
    let install = tempfile::tempdir().unwrap();
    let root = cap_std::fs::Dir::open_ambient_dir(install.path(), cap_std::ambient_authority()).unwrap();
    for package in [&license, &data, &main] {
        spkg::extract(package, &root, &spkg::ExtractOptions::default()).unwrap();
    }
    assert_eq!(root.read("usr/bin/demo").unwrap(), b"demo payload");
    assert_eq!(root.read("usr/share/demo/assets.txt").unwrap(), b"ordinary data");
    assert_eq!(root.read("usr/share/package-licenses/demo/COPYING").unwrap(), b"demo license text");
    assert!(export(&f.inputs(), &f.trusted, &signer, TARGET, BUILT_BY, &out).is_err());
    assert_eq!(fs::read_dir(&out).unwrap().count(), 3);
}

#[test]
fn refuses_missing_licenses_untrusted_signers_and_modified_payloads_without_output() {
    let f = Fixture::new(false);
    let signer = KeyPair::generate().unwrap();
    let out = f.temp.path().join("out");
    let inputs = f.inputs();
    assert!(export(&inputs[..1], &f.trusted, &signer, TARGET, BUILT_BY, &out).is_err());
    let (stranger, _) = pkg_sign::generate();
    assert!(export(&inputs, &stranger, &signer, TARGET, BUILT_BY, &out).is_err());
    fs::write(&f.sources[0].1, b"tampered").unwrap();
    assert!(export(&inputs, &f.trusted, &signer, TARGET, BUILT_BY, &out).is_err());
    assert!(!out.exists());
}

#[test]
fn refuses_to_drop_an_unmapped_soname_dependency() {
    let f = Fixture::new(true);
    let signer = KeyPair::generate().unwrap();
    let out = f.temp.path().join("out");
    let err = export(&f.inputs(), &f.trusted, &signer, TARGET, BUILT_BY, &out).unwrap_err();
    assert!(format!("{err:#}").contains("soname"));
    assert!(!out.exists());
}
