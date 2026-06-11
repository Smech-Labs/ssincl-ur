//! Regenerate the TUF conformance corpus under `test-corpus/tuf/`.
//!
//! The corpus is a committed artifact (tests are deterministic given the
//! committed bytes), so this generator runs once when the corpus changes and
//! its output is committed. To keep the artifact reproducible, every key is
//! derived from a fixed seed labelled in code; rerunning the generator with
//! the same source produces byte-identical files.
//!
//! Usage:
//!
//! ```text
//! cargo run --example regen_tuf_corpus -- ../test-corpus/tuf
//! ```
//!
//! Scope: regenerates the role-level vectors that pkg-tuf can verify with its
//! current public surface (single-role parse + verify, root rotation,
//! rollback, freeze). Mix-and-match vectors and the delegations vector are
//! left in place; they need chain-assembly conformance plumbing that is not
//! yet wired up here.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use pkg_sign::PrivateKey;
use pkg_tuf::{
    Key, MetaFile, RoleEntry, Root, SPEC_VERSION, Signer, Snapshot, TargetFile, Targets, Timestamp,
};

const SEED_ROOT_1: [u8; 32] = [0x01; 32];
const SEED_TARGETS_1: [u8; 32] = [0x02; 32];
const SEED_SNAPSHOT_1: [u8; 32] = [0x03; 32];
const SEED_TIMESTAMP_1: [u8; 32] = [0x04; 32];
const SEED_ROOT_2: [u8; 32] = [0x05; 32];

const FUTURE_EXPIRES: &str = "2030-01-01T00:00:00Z";

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: regen_tuf_corpus <path-to-test-corpus/tuf>");
        std::process::exit(2);
    }
    let root_dir = PathBuf::from(&args[1]);
    if !root_dir.is_dir() {
        eprintln!("not a directory: {}", root_dir.display());
        std::process::exit(2);
    }

    let s_root_1 = signer(SEED_ROOT_1);
    let s_targets_1 = signer(SEED_TARGETS_1);
    let s_snapshot_1 = signer(SEED_SNAPSHOT_1);
    let s_timestamp_1 = signer(SEED_TIMESTAMP_1);
    let s_root_2 = signer(SEED_ROOT_2);

    let bootstrap_root = build_bootstrap_root(
        &s_root_1,
        &s_targets_1,
        &s_snapshot_1,
        &s_timestamp_1,
    );

    write_valid_chain_bootstrap(
        &root_dir.join("valid-chains"),
        &s_root_1,
        &s_targets_1,
        &s_snapshot_1,
        &s_timestamp_1,
        &bootstrap_root,
    );

    write_valid_chain_rotation(
        &root_dir.join("valid-chains"),
        &s_root_1,
        &s_root_2,
        &s_targets_1,
        &s_snapshot_1,
        &s_timestamp_1,
    );

    write_attack_rollback(
        &root_dir.join("attack-rollback"),
        &s_targets_1,
        &s_snapshot_1,
        &s_timestamp_1,
    );

    write_attack_freeze(
        &root_dir.join("attack-freeze"),
        &s_snapshot_1,
        &s_timestamp_1,
    );

    write_attack_mix_and_match(
        &root_dir.join("attack-mix-and-match"),
        &s_targets_1,
        &s_snapshot_1,
        &s_timestamp_1,
    );

    println!("regenerated TUF corpus under {}", root_dir.display());
}

fn signer(seed: [u8; 32]) -> Signer {
    Signer::new(PrivateKey::from_bytes(seed)).expect("signer from seed")
}

fn build_bootstrap_root(
    s_root: &Signer,
    s_targets: &Signer,
    s_snapshot: &Signer,
    s_timestamp: &Signer,
) -> Root {
    let mut keys: BTreeMap<String, Key> = BTreeMap::new();
    keys.insert(s_root.keyid().to_string(), s_root.key());
    keys.insert(s_targets.keyid().to_string(), s_targets.key());
    keys.insert(s_snapshot.keyid().to_string(), s_snapshot.key());
    keys.insert(s_timestamp.keyid().to_string(), s_timestamp.key());

    let mut roles: BTreeMap<String, RoleEntry> = BTreeMap::new();
    roles.insert(
        "root".to_string(),
        RoleEntry {
            keyids: vec![s_root.keyid().to_string()],
            threshold: 1,
        },
    );
    roles.insert(
        "targets".to_string(),
        RoleEntry {
            keyids: vec![s_targets.keyid().to_string()],
            threshold: 1,
        },
    );
    roles.insert(
        "snapshot".to_string(),
        RoleEntry {
            keyids: vec![s_snapshot.keyid().to_string()],
            threshold: 1,
        },
    );
    roles.insert(
        "timestamp".to_string(),
        RoleEntry {
            keyids: vec![s_timestamp.keyid().to_string()],
            threshold: 1,
        },
    );

    Root {
        _type: "root".to_string(),
        spec_version: SPEC_VERSION.to_string(),
        version: 1,
        expires: FUTURE_EXPIRES.to_string(),
        consistent_snapshot: true,
        keys,
        roles,
    }
}

fn write_valid_chain_bootstrap(
    dir: &Path,
    s_root: &Signer,
    s_targets: &Signer,
    s_snapshot: &Signer,
    s_timestamp: &Signer,
    bootstrap_root: &Root,
) {
    let root_env = s_root.sign_role(bootstrap_root.clone()).unwrap();
    write_pretty(&dir.join("01-fresh-bootstrap-root.json"), &root_env);

    let mut targets = Targets::new(1, FUTURE_EXPIRES.to_string());
    let mut hashes = BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
    );
    targets.targets.insert(
        "hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),
        TargetFile {
            length: 1024,
            hashes,
            custom: None,
        },
    );
    let targets_env = s_targets.sign_role(targets).unwrap();
    write_pretty(&dir.join("01-fresh-bootstrap-targets.json"), &targets_env);

    let mut snapshot = Snapshot::new(1, FUTURE_EXPIRES.to_string());
    snapshot.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let snapshot_env = s_snapshot.sign_role(snapshot).unwrap();
    write_pretty(&dir.join("01-fresh-bootstrap-snapshot.json"), &snapshot_env);

    let mut timestamp = Timestamp::new(1, FUTURE_EXPIRES.to_string());
    timestamp.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let timestamp_env = s_timestamp.sign_role(timestamp).unwrap();
    write_pretty(&dir.join("01-fresh-bootstrap-timestamp.json"), &timestamp_env);
}

fn write_valid_chain_rotation(
    dir: &Path,
    s_root_1: &Signer,
    s_root_2: &Signer,
    s_targets: &Signer,
    s_snapshot: &Signer,
    s_timestamp: &Signer,
) {
    // v2: replaces the root key, leaves the other three roles intact.
    let mut keys: BTreeMap<String, Key> = BTreeMap::new();
    keys.insert(s_root_2.keyid().to_string(), s_root_2.key());
    keys.insert(s_targets.keyid().to_string(), s_targets.key());
    keys.insert(s_snapshot.keyid().to_string(), s_snapshot.key());
    keys.insert(s_timestamp.keyid().to_string(), s_timestamp.key());

    let mut roles: BTreeMap<String, RoleEntry> = BTreeMap::new();
    roles.insert(
        "root".to_string(),
        RoleEntry {
            keyids: vec![s_root_2.keyid().to_string()],
            threshold: 1,
        },
    );
    roles.insert(
        "targets".to_string(),
        RoleEntry {
            keyids: vec![s_targets.keyid().to_string()],
            threshold: 1,
        },
    );
    roles.insert(
        "snapshot".to_string(),
        RoleEntry {
            keyids: vec![s_snapshot.keyid().to_string()],
            threshold: 1,
        },
    );
    roles.insert(
        "timestamp".to_string(),
        RoleEntry {
            keyids: vec![s_timestamp.keyid().to_string()],
            threshold: 1,
        },
    );

    let v2 = Root {
        _type: "root".to_string(),
        spec_version: SPEC_VERSION.to_string(),
        version: 2,
        expires: FUTURE_EXPIRES.to_string(),
        consistent_snapshot: true,
        keys,
        roles,
    };

    // Signed by both v1's root key (rotation auth) and v2's own root key
    // (self-verify). Order doesn't matter cryptographically; we put the
    // outgoing key first to mirror the spec's "old quorum, new quorum" wording.
    let env = s_root_1.sign_role(v2).unwrap();
    let env = s_root_2.cosign(env).unwrap();
    write_pretty(&dir.join("02-key-rotation-root-v2.json"), &env);
}

fn write_attack_rollback(
    dir: &Path,
    s_targets: &Signer,
    s_snapshot: &Signer,
    s_timestamp: &Signer,
) {
    // 01: timestamp v1 served when client trusts v5.
    let mut ts = Timestamp::new(1, FUTURE_EXPIRES.to_string());
    ts.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: Some(256),
            hashes: Some(sha256_map(
                "2222222222222222222222222222222222222222222222222222222222222222",
            )),
        },
    );
    let env = s_timestamp.sign_role(ts).unwrap();
    write_pretty(&dir.join("01-old-timestamp.json"), &env);

    // 02: snapshot v2 served when client trusts v4.
    let mut ss = Snapshot::new(2, FUTURE_EXPIRES.to_string());
    ss.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 2,
            length: None,
            hashes: None,
        },
    );
    let env = s_snapshot.sign_role(ss).unwrap();
    write_pretty(&dir.join("02-old-snapshot.json"), &env);

    // 03: targets v3 served when client trusts v6.
    let mut tg = Targets::new(3, FUTURE_EXPIRES.to_string());
    let mut hashes = BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        "3333333333333333333333333333333333333333333333333333333333333333".to_string(),
    );
    tg.targets.insert(
        "hello/bin/0.9.0/1/x86_64/pkg-meta".to_string(),
        TargetFile {
            length: 1024,
            hashes,
            custom: None,
        },
    );
    let env = s_targets.sign_role(tg).unwrap();
    write_pretty(&dir.join("03-old-targets.json"), &env);
}

fn write_attack_freeze(dir: &Path, s_snapshot: &Signer, s_timestamp: &Signer) {
    // 01: timestamp v7, expires 2024-01-01 (well before the index's `now`).
    let mut ts = Timestamp::new(7, "2024-01-01T00:00:00Z".to_string());
    ts.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 7,
            length: Some(256),
            hashes: Some(sha256_map(
                "7777777777777777777777777777777777777777777777777777777777777777",
            )),
        },
    );
    let env = s_timestamp.sign_role(ts).unwrap();
    write_pretty(&dir.join("01-stale-timestamp.json"), &env);

    // 02: snapshot v7, expires 2024-06-01.
    let mut ss = Snapshot::new(7, "2024-06-01T00:00:00Z".to_string());
    ss.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 7,
            length: None,
            hashes: None,
        },
    );
    let env = s_snapshot.sign_role(ss).unwrap();
    write_pretty(&dir.join("02-stale-snapshot.json"), &env);
}

fn write_attack_mix_and_match(
    dir: &Path,
    s_targets: &Signer,
    s_snapshot: &Signer,
    s_timestamp: &Signer,
) {
    // 01: snapshot-version-mismatch. Timestamp v8 declares snapshot v3 but
    // the snapshot served is v5. The signature on each piece is real; the
    // chain rejects on the timestamp -> snapshot version binding.
    let mut ts = Timestamp::new(8, FUTURE_EXPIRES.to_string());
    ts.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 3,
            length: Some(256),
            hashes: Some(sha256_map(
                "3333333333333333333333333333333333333333333333333333333333333333",
            )),
        },
    );
    let env = s_timestamp.sign_role(ts).unwrap();
    write_pretty(
        &dir.join("01-snapshot-version-mismatch-timestamp.json"),
        &env,
    );

    let mut ss = Snapshot::new(5, FUTURE_EXPIRES.to_string());
    ss.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 5,
            length: None,
            hashes: None,
        },
    );
    let env = s_snapshot.sign_role(ss).unwrap();
    write_pretty(
        &dir.join("01-snapshot-version-mismatch-snapshot.json"),
        &env,
    );

    // 02: targets-hash-mismatch. Snapshot v4 declares targets has sha256
    // 'aa..aa'; the served targets has different (real) bytes. The
    // snapshot -> targets hash binding rejects.
    //
    // Sign targets first so the snapshot can declare the actual envelope
    // length (length is checked before hash; declaring the wrong length
    // would mask the named attack with a length mismatch). The hash itself
    // is the deliberate mismatch.
    let mut tg = Targets::new(4, FUTURE_EXPIRES.to_string());
    let mut hashes = BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
    );
    tg.targets.insert(
        "hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),
        TargetFile {
            length: 1024,
            hashes,
            custom: None,
        },
    );
    let tg_env = s_targets.sign_role(tg).unwrap();
    let tg_pretty = pretty_bytes(&tg_env);

    let mut ss = Snapshot::new(4, FUTURE_EXPIRES.to_string());
    ss.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 4,
            length: Some(tg_pretty.len() as u64),
            hashes: Some(sha256_map(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )),
        },
    );
    let ss_env = s_snapshot.sign_role(ss).unwrap();
    let _ = write_pretty(
        &dir.join("02-targets-hash-mismatch-snapshot.json"),
        &ss_env,
    );
    let _ = write_pretty(
        &dir.join("02-targets-hash-mismatch-targets.json"),
        &tg_env,
    );

    // 03: target-blob-mismatch. Targets v9 declares hello/.../pkg-meta has
    // sha256 '99..99' and length matching the blob; the actual blob bytes
    // hash to 8aa120... The blob lives next to this JSON as a .bin
    // companion (committed separately, unchanged by this generator).
    let mut tg = Targets::new(9, FUTURE_EXPIRES.to_string());
    let mut hashes = BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        "9999999999999999999999999999999999999999999999999999999999999999".to_string(),
    );
    tg.targets.insert(
        "hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),
        TargetFile {
            length: 31, // matches the 31-byte companion blob
            hashes,
            custom: None,
        },
    );
    let env = s_targets.sign_role(tg).unwrap();
    write_pretty(&dir.join("03-target-blob-mismatch-targets.json"), &env);
}

fn sha256_map(hex: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("sha256".to_string(), hex.to_string());
    m
}

fn pretty_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).expect("serialize envelope");
    bytes.push(b'\n');
    bytes
}

fn write_pretty<T: serde::Serialize>(path: &Path, value: &T) -> Vec<u8> {
    let bytes = pretty_bytes(value);
    fs::write(path, &bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("  wrote {}", path.display());
    bytes
}

