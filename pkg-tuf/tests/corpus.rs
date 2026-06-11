//! Corpus-driven conformance tests.
//!
//! Walks `../test-corpus/tuf/<category>/index.toml` and exercises each vector
//! against the appropriate pkg-tuf primitive. The corpus is the source of
//! truth: tests assert what each `index.toml` entry declares as the expected
//! outcome, never hardcoded conclusions.
//!
//! Scope: single-role accept/reject vectors plus root rotation. Mix-and-match
//! vectors and the delegations vector require chain-assembly support beyond
//! what is currently wired here; they are listed and explicitly skipped so
//! the test fails loudly if a new vector lands in those directories without
//! being routed.
//!
//! Vector regeneration: `cargo run -p pkg-tuf --example regen_tuf_corpus --
//! ../test-corpus/tuf` (run from the workspace root).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use pkg_tuf::{
    MetaFile, Root, Signed, Snapshot, Targets, Timestamp, check_no_rollback, check_not_expired,
    parse_expires, verify_chain, verify_role, verify_root, verify_root_rotation, verify_target,
};

#[derive(Deserialize, Debug)]
struct Index {
    #[serde(default, rename = "vector")]
    vectors: Vec<Vector>,
}

#[derive(Deserialize, Debug)]
struct Vector {
    file: String,
    #[allow(dead_code)]
    description: String,
    expect: String,
    role: String,
    #[serde(default)]
    attack: Option<String>,
    #[serde(default)]
    client_state_ver: Option<u64>,
    #[serde(default)]
    served_ver: Option<u64>,
    #[serde(default)]
    now: Option<String>,
    #[serde(default)]
    companion: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    declared_sha256: Option<String>,
    #[serde(default)]
    served_sha256: Option<String>,
}

fn corpus_root() -> PathBuf {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    crate_dir
        .parent()
        .expect("crate has a parent (workspace root)")
        .join("test-corpus")
        .join("tuf")
}

fn load_index(category: &str) -> Index {
    let path = corpus_root().join(category).join("index.toml");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    toml::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn read_fixture(category: &str, file: &str) -> Vec<u8> {
    let path = corpus_root().join(category).join(file);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn fixture_files(category: &str) -> Vec<String> {
    let dir = corpus_root().join(category);
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display())) {
        let entry = entry.expect("entry");
        let path = entry.path();
        let name = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name == "index.toml" || name == "README.md" {
            continue;
        }
        out.push(name);
    }
    out.sort();
    out
}

#[test]
fn corpus_index_covers_every_fixture() {
    for category in [
        "valid-chains",
        "attack-rollback",
        "attack-freeze",
        "attack-mix-and-match",
    ] {
        let index = load_index(category);
        let mut listed: Vec<&str> = Vec::new();
        for v in &index.vectors {
            listed.push(v.file.as_str());
            if let Some(c) = v.companion.as_deref() {
                listed.push(c);
            }
        }
        for file in fixture_files(category) {
            assert!(
                listed.contains(&file.as_str()),
                "{category}/{file} is on disk but missing from index.toml \
                 (add a [[vector]] entry or reference it as a companion)"
            );
        }
    }
}

#[test]
fn valid_chains_accept() {
    let index = load_index("valid-chains");
    let bootstrap_root_bytes = read_fixture("valid-chains", "01-fresh-bootstrap-root.json");
    let bootstrap_root = verify_root(&bootstrap_root_bytes, None)
        .expect("bootstrap root self-verifies");

    for v in &index.vectors {
        let bytes = read_fixture("valid-chains", &v.file);
        match v.file.as_str() {
            "01-fresh-bootstrap-root.json" => {
                let parsed = verify_root(&bytes, None)
                    .unwrap_or_else(|e| panic!("{}: {e:?}", v.file));
                assert_eq!(parsed.version, 1);
                assert_eq!(v.expect, "accept");
            }
            "01-fresh-bootstrap-targets.json" => {
                let env: Signed<Targets> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Targets>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: {e:?}", v.file));
                assert_eq!(v.expect, "accept");
            }
            "01-fresh-bootstrap-snapshot.json" => {
                let env: Signed<Snapshot> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Snapshot>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: {e:?}", v.file));
                assert_eq!(v.expect, "accept");
            }
            "01-fresh-bootstrap-timestamp.json" => {
                let env: Signed<Timestamp> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Timestamp>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: {e:?}", v.file));
                assert_eq!(v.expect, "accept");
            }
            "02-key-rotation-root-v2.json" => {
                let env: Signed<Root> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_root_rotation(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: rotation: {e:?}", v.file));
                pkg_tuf::verify_root_self(&env)
                    .unwrap_or_else(|e| panic!("{}: self-verify: {e:?}", v.file));
                assert_eq!(v.expect, "accept");
            }
            "03-delegated-targets.json" => {
                // Delegations are not yet modeled by pkg-tuf. The vector
                // remains in the corpus as a stable conformance entry; once
                // delegations land here, this branch should switch to a real
                // verify call.
                assert_eq!(v.attack.as_deref(), Some("none"));
                assert_eq!(v.expect, "accept");
                eprintln!("note: skipped {} (delegations pending)", v.file);
            }
            other => panic!("unrouted valid-chains vector: {other}"),
        }
    }
}

#[test]
fn rollback_attacks_are_caught_by_version_comparison() {
    let index = load_index("attack-rollback");
    let bootstrap_root_bytes = read_fixture("valid-chains", "01-fresh-bootstrap-root.json");
    let bootstrap_root =
        verify_root(&bootstrap_root_bytes, None).expect("bootstrap root self-verifies");

    for v in &index.vectors {
        assert_eq!(v.expect, "reject", "{}: index expects reject", v.file);
        assert_eq!(v.attack.as_deref(), Some("rollback"));
        let trusted_ver = v
            .client_state_ver
            .unwrap_or_else(|| panic!("{}: missing client_state_ver", v.file));
        let served_ver = v
            .served_ver
            .unwrap_or_else(|| panic!("{}: missing served_ver", v.file));
        assert!(served_ver < trusted_ver, "{}: vector misconfigured", v.file);

        let bytes = read_fixture("attack-rollback", &v.file);
        match v.role.as_str() {
            "timestamp" => {
                let env: Signed<Timestamp> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                // Signature alone is fine -- attacker has a real signed envelope.
                verify_role::<Timestamp>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: signature unexpectedly invalid: {e:?}", v.file));
                let trusted = synth_timestamp(trusted_ver);
                check_no_rollback::<Timestamp>(&trusted, &env.signed)
                    .err()
                    .unwrap_or_else(|| panic!("{}: rollback not caught", v.file));
            }
            "snapshot" => {
                let env: Signed<Snapshot> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Snapshot>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: signature unexpectedly invalid: {e:?}", v.file));
                let trusted = synth_snapshot(trusted_ver);
                check_no_rollback::<Snapshot>(&trusted, &env.signed)
                    .err()
                    .unwrap_or_else(|| panic!("{}: rollback not caught", v.file));
            }
            "targets" => {
                let env: Signed<Targets> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Targets>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: signature unexpectedly invalid: {e:?}", v.file));
                let trusted = synth_targets(trusted_ver);
                check_no_rollback::<Targets>(&trusted, &env.signed)
                    .err()
                    .unwrap_or_else(|| panic!("{}: rollback not caught", v.file));
            }
            other => panic!("{}: unknown role {other}", v.file),
        }
        let _ = &v.notes;
    }
}

#[test]
fn freeze_attacks_are_caught_by_expiry() {
    let index = load_index("attack-freeze");
    let bootstrap_root_bytes = read_fixture("valid-chains", "01-fresh-bootstrap-root.json");
    let bootstrap_root =
        verify_root(&bootstrap_root_bytes, None).expect("bootstrap root self-verifies");

    for v in &index.vectors {
        assert_eq!(v.expect, "reject", "{}: index expects reject", v.file);
        assert_eq!(v.attack.as_deref(), Some("freeze"));
        let now_str = v
            .now
            .as_deref()
            .unwrap_or_else(|| panic!("{}: missing now", v.file));
        let now = parse_expires(now_str)
            .unwrap_or_else(|e| panic!("{}: bad now {now_str:?}: {e:?}", v.file));

        let bytes = read_fixture("attack-freeze", &v.file);
        match v.role.as_str() {
            "timestamp" => {
                let env: Signed<Timestamp> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Timestamp>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: signature unexpectedly invalid: {e:?}", v.file));
                check_not_expired::<Timestamp>(&env.signed, now)
                    .err()
                    .unwrap_or_else(|| panic!("{}: freeze not caught", v.file));
            }
            "snapshot" => {
                let env: Signed<Snapshot> = Signed::parse(&bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Snapshot>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: signature unexpectedly invalid: {e:?}", v.file));
                check_not_expired::<Snapshot>(&env.signed, now)
                    .err()
                    .unwrap_or_else(|| panic!("{}: freeze not caught", v.file));
            }
            other => panic!("{}: unknown role {other}", v.file),
        }
    }
}

#[test]
fn mix_and_match_attacks_are_caught_by_chain_or_target_check() {
    // Three vector pairs:
    //   01 (snapshot version mismatch) -- timestamp says snapshot v3, snapshot
    //      is v5. verify_chain rejects on the timestamp -> snapshot version
    //      binding. Targets is synthesized at runtime since it isn't part of
    //      the recorded attack and verify_chain needs all four roles.
    //   02 (targets hash mismatch) -- snapshot says targets has hash 'aa..',
    //      targets bytes hash to something else. verify_chain rejects on the
    //      snapshot -> targets hash binding. Timestamp is synthesized to
    //      bind the served snapshot, so the timestamp -> snapshot check
    //      passes and we reach the snapshot -> targets failure.
    //   03 (target blob mismatch) -- targets declares hash 99.., the served
    //      blob hashes to something else. This is the verify_target check on
    //      a per-blob entry, run after a chain has verified.
    //
    // Each vector pair iterates twice (timestamp and snapshot, or snapshot
    // and targets). To avoid running the same check twice, route on the
    // *primary* file of each pair -- i.e. the lower role in the chain --
    // and ignore the partner.
    let index = load_index("attack-mix-and-match");
    let bootstrap_root_bytes = read_fixture("valid-chains", "01-fresh-bootstrap-root.json");
    let bootstrap_root =
        verify_root(&bootstrap_root_bytes, None).expect("bootstrap root self-verifies");

    for v in &index.vectors {
        assert_eq!(v.expect, "reject", "{}: must be reject", v.file);
        assert_eq!(v.attack.as_deref(), Some("mix-and-match"));

        match v.file.as_str() {
            "01-snapshot-version-mismatch-snapshot.json" => {
                let ts_bytes = read_fixture(
                    "attack-mix-and-match",
                    "01-snapshot-version-mismatch-timestamp.json",
                );
                let ss_bytes = read_fixture("attack-mix-and-match", &v.file);
                let tg_bytes = synth_targets_envelope_bytes(5);
                let err = verify_chain(&bootstrap_root, &ts_bytes, &ss_bytes, &tg_bytes)
                    .err()
                    .unwrap_or_else(|| {
                        panic!("{}: verify_chain unexpectedly accepted", v.file)
                    });
                matches!(
                    err,
                    pkg_tuf::Error::MetaVersionMismatch {
                        role: "timestamp",
                        filename: "snapshot.json",
                        ..
                    }
                )
                .then_some(())
                .unwrap_or_else(|| panic!("{}: wrong rejection: {err:?}", v.file));
            }
            "02-targets-hash-mismatch-targets.json" => {
                let ss_bytes = read_fixture(
                    "attack-mix-and-match",
                    "02-targets-hash-mismatch-snapshot.json",
                );
                let tg_bytes = read_fixture("attack-mix-and-match", &v.file);
                let ts_bytes = synth_timestamp_envelope_bytes(8, 4, &ss_bytes);
                let err = verify_chain(&bootstrap_root, &ts_bytes, &ss_bytes, &tg_bytes)
                    .err()
                    .unwrap_or_else(|| {
                        panic!("{}: verify_chain unexpectedly accepted", v.file)
                    });
                matches!(
                    err,
                    pkg_tuf::Error::MetaHashMismatch {
                        role: "snapshot",
                        filename: "targets.json",
                        ..
                    }
                )
                .then_some(())
                .unwrap_or_else(|| panic!("{}: wrong rejection: {err:?}", v.file));
            }
            "03-target-blob-mismatch-targets.json" => {
                let tg_bytes = read_fixture("attack-mix-and-match", &v.file);
                let env: Signed<Targets> = Signed::parse(&tg_bytes)
                    .unwrap_or_else(|e| panic!("{}: parse: {e:?}", v.file));
                verify_role::<Targets>(&bootstrap_root, &env)
                    .unwrap_or_else(|e| panic!("{}: signature unexpectedly invalid: {e:?}", v.file));
                let companion = v.companion.as_deref().expect("vector 03 has companion");
                let blob = read_fixture("attack-mix-and-match", companion);
                // Confirm the served blob really does hash to served_sha256
                // (otherwise the test could pass for the wrong reason).
                if let Some(want) = v.served_sha256.as_deref() {
                    let got = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&blob));
                    assert_eq!(got, want, "{}: blob hash drift", v.file);
                }
                let mut rejected = false;
                for target in env.signed.targets.values() {
                    if verify_target(target, &blob).is_err() {
                        rejected = true;
                        break;
                    }
                }
                assert!(rejected, "{}: verify_target unexpectedly accepted", v.file);
            }
            // The partner files are handled by their primaries above.
            "01-snapshot-version-mismatch-timestamp.json"
            | "02-targets-hash-mismatch-snapshot.json" => continue,
            other => panic!("unrouted mix-and-match vector: {other}"),
        }
    }
}

fn synth_targets_envelope_bytes(version: u64) -> Vec<u8> {
    use pkg_sign::PrivateKey;
    use pkg_tuf::{Signer, TargetFile};
    use std::collections::BTreeMap;
    // Same seeded targets key as the regen example; the bootstrap root
    // enrolls this keyid for the targets role.
    let signer = Signer::new(PrivateKey::from_bytes([0x02; 32])).unwrap();
    let mut tg = Targets::new(version, "2030-01-01T00:00:00Z".to_string());
    let mut hashes = BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
    );
    tg.targets.insert(
        "hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),
        TargetFile { length: 1024, hashes, custom: None },
    );
    let env = signer.sign_role(tg).unwrap();
    env.to_json_bytes().unwrap()
}

fn synth_timestamp_envelope_bytes(
    version: u64,
    snapshot_version: u64,
    snapshot_bytes: &[u8],
) -> Vec<u8> {
    use pkg_sign::PrivateKey;
    use pkg_tuf::Signer;
    let signer = Signer::new(PrivateKey::from_bytes([0x04; 32])).unwrap();
    let mut ts = Timestamp::new(version, "2030-01-01T00:00:00Z".to_string());
    let h = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(snapshot_bytes));
    let mut hashes = std::collections::BTreeMap::new();
    hashes.insert("sha256".to_string(), h);
    ts.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: snapshot_version,
            length: Some(snapshot_bytes.len() as u64),
            hashes: Some(hashes),
        },
    );
    let env = signer.sign_role(ts).unwrap();
    env.to_json_bytes().unwrap()
}

fn synth_timestamp(version: u64) -> Timestamp {
    Timestamp {
        _type: "timestamp".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version,
        expires: "2099-12-31T23:59:59Z".to_string(),
        meta: Default::default(),
    }
}

fn synth_snapshot(version: u64) -> Snapshot {
    Snapshot {
        _type: "snapshot".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version,
        expires: "2099-12-31T23:59:59Z".to_string(),
        meta: Default::default(),
    }
}

fn synth_targets(version: u64) -> Targets {
    Targets {
        _type: "targets".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version,
        expires: "2099-12-31T23:59:59Z".to_string(),
        targets: Default::default(),
    }
}
