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
    Root, Signed, Snapshot, Targets, Timestamp, check_no_rollback, check_not_expired,
    parse_expires, verify_role, verify_root, verify_root_rotation,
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
fn mix_and_match_vectors_are_listed_pending_chain_assembly() {
    // Mix-and-match vectors are valid signed envelopes that disagree across
    // roles, so they require assembling a verify_chain call from the corpus
    // pieces (and synthesizing missing pieces). Until that wiring lands,
    // assert the index entries are present and well-formed so the corpus
    // does not silently drift.
    let index = load_index("attack-mix-and-match");
    assert!(!index.vectors.is_empty(), "mix-and-match index is empty");
    for v in &index.vectors {
        assert_eq!(v.expect, "reject", "{}: must be reject", v.file);
        assert_eq!(v.attack.as_deref(), Some("mix-and-match"));
        // Companions are paired or self-referential metadata; either shape
        // is allowed but the field exists for every entry.
        assert!(
            v.companion.is_some() || v.declared_sha256.is_some() || v.served_sha256.is_some(),
            "{}: mix-and-match entries must declare a companion or hash pair",
            v.file
        );
    }
    eprintln!("note: mix-and-match conformance pending chain-assembly support");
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
