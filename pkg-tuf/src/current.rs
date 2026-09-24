//! Which `pkg-meta` targets a repo calls current.
//!
//! `targets.json` used to answer this directly, by carrying one entry per
//! current `N-V-R`. That put the whole distribution on the update hot path --
//! 20,139 of Common's 20,143 entries, 4.25 MiB, none of which a client
//! resolving a pin ever reads -- so the map moved out into `current.json`, a
//! single hash-pinned target, exactly as `archive.json` did for history. See
//! `docs/design/repo.md`, "`current.json`".
//!
//! Every reader of the current set has to ask the same question through the
//! same rule, or they disagree about what the repo published. The rule is one
//! line: `current.json` when the repo pins one, else the `pkgs/` entries in
//! `targets.json`. The fallback is what a repo whose producer predates the
//! split still answers with, and what every repo answers with during the
//! transition, when the entries are written to both.
//!
//! Pure on purpose. This crate does no file IO, and a caller reaching the
//! bytes over HTTP does not read them the way one reading a directory does --
//! so the caller fetches, and this decides.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::error::Error;
use crate::role::{TargetFile, Targets};

/// TUF target key of the bounded current set.
pub const CURRENT_TARGET_KEY: &str = "metadata/current.json";

/// Whether a targets key names a package manifest.
pub fn is_pkg_meta_key(key: &str) -> bool {
    key.starts_with("pkgs/") && key.ends_with("/pkg-meta")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetMap {
    schema: u32,
    #[serde(deserialize_with = "crate::de::unique_btreemap")]
    targets: BTreeMap<String, TargetFile>,
}

/// Parse a demoted target map -- `current.json` or `archive.json`.
///
/// Both are `{"schema":1,"targets":{<key>:<TargetFile>}}`; they differ only in
/// which set they carry.
pub fn parse_target_map(bytes: &[u8]) -> Result<BTreeMap<String, TargetFile>, Error> {
    let map: TargetMap =
        serde_json::from_slice(bytes).map_err(|e| Error::TargetMapMalformed(e.to_string()))?;
    if map.schema != 1 {
        return Err(Error::TargetMapMalformed(format!(
            "unsupported schema {}",
            map.schema
        )));
    }
    Ok(map.targets)
}

/// The repo's current `pkg-meta` set.
///
/// `current_json` is the bytes of [`CURRENT_TARGET_KEY`]; checking them
/// against the pin is the caller's job, because repo-server writes the map
/// before it signs the targets that pin it. `None` takes the `pkgs/` fallback,
/// and is an error once `targets` pins a map: that repo has no fallback left,
/// so the answer would silently be empty.
pub fn current_set(
    targets: &Targets,
    current_json: Option<&[u8]>,
) -> Result<BTreeMap<String, TargetFile>, Error> {
    if let Some(bytes) = current_json {
        return parse_target_map(bytes);
    }
    if targets.targets.contains_key(CURRENT_TARGET_KEY) {
        return Err(Error::CurrentMapMissing);
    }
    Ok(targets
        .targets
        .iter()
        .filter(|(k, _)| is_pkg_meta_key(k))
        .map(|(k, tf)| (k.clone(), tf.clone()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tf(sha: &str) -> TargetFile {
        TargetFile {
            length: 1,
            hashes: [("sha256".to_string(), sha.to_string())].into_iter().collect(),
            custom: None,
        }
    }

    fn targets_with(keys: &[&str]) -> Targets {
        Targets {
            _type: "targets".into(),
            spec_version: "1.0.0".into(),
            version: 1,
            expires: "2099-01-01T00:00:00Z".into(),
            targets: keys.iter().map(|k| ((*k).to_string(), tf("aa"))).collect(),
        }
    }

    #[test]
    fn the_fallback_is_the_pkgs_entries_in_targets() {
        let t = targets_with(&[
            "pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta",
            "metadata/archive.json",
            "metadata/resolve-index",
        ]);
        let got = current_set(&t, None).unwrap();
        assert_eq!(got.len(), 1);
        assert!(got.contains_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));
    }

    #[test]
    fn current_json_wins_over_targets_and_is_the_whole_answer() {
        // Post-cutover targets.json carries no pkgs/ keys at all, so a reader
        // that merged the two would still be right and a reader that preferred
        // targets.json would see nothing. Preferring the map is what makes the
        // cutover invisible.
        let t = targets_with(&["pkgs/stale/bin/1/1/x86_64/pkg-meta"]);
        let map = br#"{"schema":1,"targets":{"pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta":{"length":7,"hashes":{"sha256":"bb"}}}}"#;
        let got = current_set(&t, Some(map)).unwrap();
        assert_eq!(got.len(), 1);
        assert!(got.contains_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));
        assert!(!got.contains_key("pkgs/stale/bin/1/1/x86_64/pkg-meta"));
    }

    #[test]
    fn an_empty_current_json_is_not_the_fallback() {
        // A repo that genuinely publishes nothing must not read as "ask
        // targets.json instead", or a retracted-to-empty repo would serve its
        // old set back.
        let t = targets_with(&["pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"]);
        let got = current_set(&t, Some(br#"{"schema":1,"targets":{}}"#)).unwrap();
        assert!(got.is_empty());
    }

    #[test]
    fn a_malformed_map_is_an_error_not_a_silent_fallback() {
        let t = targets_with(&["pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"]);
        assert!(current_set(&t, Some(b"{")).is_err());
        assert!(current_set(&t, Some(br#"{"schema":1}"#)).is_err());
    }

    fn malformed(bytes: &[u8]) -> String {
        match parse_target_map(bytes) {
            Err(Error::TargetMapMalformed(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_duplicate_target_key_is_refused() {
        let m = malformed(
            br#"{"schema":1,"targets":{"k":{"length":1,"hashes":{"sha256":"aa"}},"k":{"length":9,"hashes":{"sha256":"cc"}}}}"#,
        );
        assert!(m.contains("duplicate"), "{m}");
    }

    #[test]
    fn a_duplicate_hash_algorithm_is_refused() {
        let m = malformed(
            br#"{"schema":1,"targets":{"k":{"length":1,"hashes":{"sha256":"aa","sha256":"bb"}}}}"#,
        );
        assert!(m.contains("duplicate"), "{m}");
    }

    #[test]
    fn only_schema_1_is_read() {
        assert!(malformed(br#"{"schema":2,"targets":{}}"#).contains("schema 2"));
        assert!(malformed(br#"{"targets":{}}"#).contains("schema"));
    }

    #[test]
    fn an_unknown_top_level_key_is_refused() {
        let m = malformed(br#"{"schema":1,"targets":{},"extra":1}"#);
        assert!(m.contains("extra"), "{m}");
    }

    #[test]
    fn a_pinned_map_that_was_not_supplied_is_an_error() {
        let t = targets_with(&["pkgs/stale/bin/1/1/x86_64/pkg-meta", CURRENT_TARGET_KEY]);
        assert!(matches!(current_set(&t, None), Err(Error::CurrentMapMissing)));
    }

    #[test]
    fn a_payload_key_is_not_a_pkg_meta() {
        assert!(is_pkg_meta_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));
        assert!(!is_pkg_meta_key("data/aa/bb/aabb"));
        assert!(!is_pkg_meta_key("pkgs/acl/bin/2.4.0/1/x86_64/payload"));
        assert!(!is_pkg_meta_key("metadata/current.json"));
    }
}
