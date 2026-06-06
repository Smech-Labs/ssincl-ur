#![allow(dead_code)]

use std::collections::BTreeMap;

use pkg_format::{
    Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
};
use pkg_resolve::{RepoIndex, Selected};
use pkg_sign::{PrivateKey, PublicKey};

pub fn empty_repo() -> RepoIndex {
    RepoIndex::new()
}

pub fn sample_manifest(name: &str, version: &str) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "11".repeat(32),
            size: 0,
        },
        deps: Deps {
            requires: BTreeMap::new(),
            provides: BTreeMap::new(),
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn sign_in_place(sk: &PrivateKey, manifest: &mut Manifest) {
    let pk = sk.public_key();
    manifest.signature.public_key = pkg_sign::encode_pubkey(&pk);
    let sig = pkg_sign::sign(sk, manifest);
    manifest.signature.value = sig.to_hex();
}

pub fn signed_into_repo(sk: &PrivateKey, mut manifest: Manifest) -> (Selected, RepoIndex) {
    sign_in_place(sk, &mut manifest);
    let sel = Selected::from_manifest(&manifest);
    let mut repo = RepoIndex::new();
    repo.insert(manifest);
    (sel, repo)
}

/// Sign a manifest, then tamper with its `package.version` field
/// AFTER signing. The signature value and public key stay populated;
/// the canonical bytes that pkg-sign hashes will no longer match the
/// signature, so verification must fail.
pub fn tampered_after_signing(sk: &PrivateKey, mut manifest: Manifest) -> Manifest {
    sign_in_place(sk, &mut manifest);
    manifest.package.version = "9.9.9".into();
    manifest
}

/// Generate a keypair that is intentionally not threaded into a trust
/// anchor in the calling test. Useful for "signed by a key we do not
/// trust" cases.
pub fn untrusted_keypair() -> (PublicKey, PrivateKey) {
    pkg_sign::generate()
}
