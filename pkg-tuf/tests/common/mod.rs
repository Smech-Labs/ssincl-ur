#![allow(dead_code)]

use pkg_sign::PrivateKey;
use pkg_tuf::{
    MetaFile, RoleEntry, RoleName, Root, Signer, Snapshot, TargetFile, Targets, Timestamp, enroll,
};
use std::collections::BTreeMap;

pub fn signer_from_seed(seed: u8) -> Signer {
    Signer::new(PrivateKey::from_bytes([seed; 32])).expect("signer")
}

pub fn future_expires() -> String {
    "2099-12-31T23:59:59Z".to_string()
}

pub fn fresh_root_single_signer(signer: &Signer) -> Root {
    let mut r = Root::new(1, future_expires());
    enroll(&mut r, RoleName::Root, signer).unwrap();
    enroll(&mut r, RoleName::Targets, signer).unwrap();
    enroll(&mut r, RoleName::Snapshot, signer).unwrap();
    enroll(&mut r, RoleName::Timestamp, signer).unwrap();
    r
}

/// A root where `role_signers` are enrolled as the named role with the given
/// threshold. Other roles get `default_signer` at threshold 1 to keep Root
/// well-formed.
pub fn root_with_role(
    default_signer: &Signer,
    role: RoleName,
    role_signers: &[&Signer],
    threshold: u32,
) -> Root {
    let mut r = Root::new(1, future_expires());
    for n in [
        RoleName::Root,
        RoleName::Targets,
        RoleName::Snapshot,
        RoleName::Timestamp,
    ] {
        if n == role {
            for s in role_signers {
                r.keys.insert(s.keyid().to_string(), s.key());
            }
            r.roles.insert(
                role.as_str().to_string(),
                RoleEntry {
                    keyids: role_signers.iter().map(|s| s.keyid().to_string()).collect(),
                    threshold,
                },
            );
        } else {
            enroll(&mut r, n, default_signer).unwrap();
        }
    }
    r
}

pub fn sample_targets() -> Targets {
    let mut t = Targets::new(1, future_expires());
    let mut hashes = BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    );
    t.targets.insert(
        "pkgs/example/main/1.0.0/1/x86_64/pkg-meta".to_string(),
        TargetFile { length: 42, hashes },
    );
    t
}

pub fn sample_snapshot() -> Snapshot {
    let mut s = Snapshot::new(1, future_expires());
    s.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    s
}

pub fn sample_timestamp() -> Timestamp {
    let mut t = Timestamp::new(1, future_expires());
    t.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    t
}
