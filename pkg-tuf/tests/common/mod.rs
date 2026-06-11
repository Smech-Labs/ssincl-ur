#![allow(dead_code)]

use pkg_sign::PrivateKey;
use pkg_tuf::{
    MetaFile, RoleEntry, RoleName, Root, Signer, Snapshot, TargetFile, Targets, Timestamp, enroll,
};
use sha2::Digest;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

pub fn signer_from_seed(seed: u8) -> Signer {
    Signer::new(PrivateKey::from_bytes([seed; 32])).expect("signer")
}

pub fn future_expires() -> String {
    "2099-12-31T23:59:59Z".to_string()
}

pub fn at(s: &str) -> SystemTime {
    pkg_tuf::parse_expires(s).expect("test timestamp parses")
}

pub fn at_offset(s: &str, delta_secs: i64) -> SystemTime {
    let base = at(s);
    if delta_secs >= 0 {
        base + Duration::from_secs(delta_secs as u64)
    } else {
        base - Duration::from_secs((-delta_secs) as u64)
    }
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
        "pkgs/example/bin/1.0.0/1/x86_64/pkg-meta".to_string(),
        TargetFile { length: 42, hashes, custom: None },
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

pub fn sha256_hex(bytes: &[u8]) -> String {
    let h = sha2::Sha256::digest(bytes);
    hex::encode(h)
}

pub fn sha256_map(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("sha256".to_string(), sha256_hex(bytes));
    m
}

/// Build a fully signed and self-consistent chain at version 1: root enrols
/// `signer` for all four roles; targets is signed; snapshot binds targets by
/// version + length + sha256; timestamp binds snapshot the same way.
pub fn build_chain(
    signer: &Signer,
    targets_version: u64,
    snapshot_version: u64,
    timestamp_version: u64,
) -> (Root, Vec<u8>, Vec<u8>, Vec<u8>) {
    let root = fresh_root_single_signer(signer);

    let mut targets = sample_targets();
    targets.version = targets_version;
    let targets_env = signer.sign_role(targets).unwrap();
    let targets_bytes = targets_env.to_json_bytes().unwrap();

    let mut snapshot = Snapshot::new(snapshot_version, future_expires());
    snapshot.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: targets_version,
            length: Some(targets_bytes.len() as u64),
            hashes: Some(sha256_map(&targets_bytes)),
        },
    );
    let snapshot_env = signer.sign_role(snapshot).unwrap();
    let snapshot_bytes = snapshot_env.to_json_bytes().unwrap();

    let mut timestamp = Timestamp::new(timestamp_version, future_expires());
    timestamp.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: snapshot_version,
            length: Some(snapshot_bytes.len() as u64),
            hashes: Some(sha256_map(&snapshot_bytes)),
        },
    );
    let timestamp_env = signer.sign_role(timestamp).unwrap();
    let timestamp_bytes = timestamp_env.to_json_bytes().unwrap();

    (root, timestamp_bytes, snapshot_bytes, targets_bytes)
}

/// Same as `build_chain` but the snapshot/timestamp meta entries omit
/// length and hashes (TUF spec allows this -- only version is mandatory).
pub fn build_chain_version_only(
    signer: &Signer,
    targets_version: u64,
    snapshot_version: u64,
    timestamp_version: u64,
) -> (Root, Vec<u8>, Vec<u8>, Vec<u8>) {
    let root = fresh_root_single_signer(signer);

    let mut targets = sample_targets();
    targets.version = targets_version;
    let targets_env = signer.sign_role(targets).unwrap();
    let targets_bytes = targets_env.to_json_bytes().unwrap();

    let mut snapshot = Snapshot::new(snapshot_version, future_expires());
    snapshot.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: targets_version,
            length: None,
            hashes: None,
        },
    );
    let snapshot_env = signer.sign_role(snapshot).unwrap();
    let snapshot_bytes = snapshot_env.to_json_bytes().unwrap();

    let mut timestamp = Timestamp::new(timestamp_version, future_expires());
    timestamp.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: snapshot_version,
            length: None,
            hashes: None,
        },
    );
    let timestamp_env = signer.sign_role(timestamp).unwrap();
    let timestamp_bytes = timestamp_env.to_json_bytes().unwrap();

    (root, timestamp_bytes, snapshot_bytes, targets_bytes)
}
