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

use crate::error::Error;
use crate::role::{TargetFile, Targets};

/// TUF target key of the bounded current set.
pub const CURRENT_TARGET_KEY: &str = "metadata/current.json";

/// Whether a targets key names a package manifest.
pub fn is_pkg_meta_key(key: &str) -> bool {
    key.starts_with("pkgs/") && key.ends_with("/pkg-meta")
}

/// Parse a demoted target map -- `current.json` or `archive.json`.
///
/// Both are `{"schema":1,"targets":{<key>:<TargetFile>}}`; they differ only in
/// which set they carry.
pub fn parse_target_map(bytes: &[u8]) -> Result<BTreeMap<String, TargetFile>, Error> {
    let doc: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| Error::TargetMapMalformed(e.to_string()))?;
    let obj = doc
        .get("targets")
        .and_then(|t| t.as_object())
        .ok_or_else(|| Error::TargetMapMalformed("target map has no targets object".to_string()))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let tf: TargetFile = serde_json::from_value(v.clone())
            .map_err(|e| Error::TargetMapMalformed(format!("target {k}: {e}")))?;
        out.insert(k.clone(), tf);
    }
    Ok(out)
}

/// The repo's current `pkg-meta` set.
///
/// `current_json` is the verified bytes of [`CURRENT_TARGET_KEY`] when
/// `targets` pins it and the caller could get them; `None` takes the fallback.
/// A caller that cannot fetch must pass `None` rather than an empty map, so
/// "this repo publishes none" and "I did not look" stay distinguishable.
pub fn current_set(
    targets: &Targets,
    current_json: Option<&[u8]>,
) -> Result<BTreeMap<String, TargetFile>, Error> {
    if let Some(bytes) = current_json {
        return parse_target_map(bytes);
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

    #[test]
    fn a_payload_key_is_not_a_pkg_meta() {
        assert!(is_pkg_meta_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));
        assert!(!is_pkg_meta_key("data/aa/bb/aabb"));
        assert!(!is_pkg_meta_key("pkgs/acl/bin/2.4.0/1/x86_64/payload"));
        assert!(!is_pkg_meta_key("metadata/current.json"));
    }
}
