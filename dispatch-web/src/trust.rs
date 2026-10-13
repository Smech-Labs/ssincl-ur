//! Local-trust read endpoint.
//!
//! `GET /local/trust` -- not proxied; reads the rest of the stage
//! repo's TUF metadata next to `targets.json` and projects a flat
//! view of versions, expiry, signature counts, role thresholds /
//! keyids, and the key set itself.
//!
//! No signature verification, no chain check. The job here is to
//! surface what is on disk so an operator can answer "is anything
//! about to expire?" / "did the keyset change?" before a live
//! verifier downstream notices. A standalone TUF verify pass
//! belongs in a future hardening surface.
//!
//! Root discovery: the stage repo runs with `consistent_snapshot
//! = true`, so root is published as `<N>.root.json` (one file per
//! version). The reader picks the highest `<N>` and surfaces that
//! one; older versions are not enumerated.
//!
//! `?repo=<name>` picks the repo; without it the default stage repo is
//! served. `GET /local/trust/keys` projects every published repo's newest
//! root side by side, because public repos no longer share a root key
//! (`docs/design/trust.md`, root version 3).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[derive(Clone, Default)]
pub struct LocalTrust {
    /// An explicit `--stage-repo` pin. Set -> used verbatim, no scan.
    pub metadata_dir: Option<Arc<PathBuf>>,
    /// `<data-dir>/repos/`, scanned per request when there is no pin, so a
    /// repo that publishes its first package after startup becomes visible
    /// without a restart.
    pub repo_root: Option<Arc<PathBuf>>,
}

impl LocalTrust {
    /// The metadata dir to serve, resolved now rather than at startup.
    pub fn resolve(&self) -> Option<PathBuf> {
        if let Some(pin) = self.metadata_dir.as_deref() {
            return Some(pin.clone());
        }
        crate::data_dir::default_stage_metadata_dir(self.repo_root.as_deref()?)
    }

    /// The metadata dir of the repo `name` names, as `/local/repos` lists
    /// it. Errors starting `not found:` map to 404.
    pub fn resolve_repo(&self, name: &str) -> Result<PathBuf, String> {
        let Some(root) = self.repo_root.as_deref() else {
            return Err("not found: no repo root to pick a repo from".into());
        };
        if !crate::repos::is_valid_repo_name(name) {
            return Err(format!("not found: invalid repo name '{name}'"));
        }
        let meta = root.join(name).join("metadata");
        if !meta.join("targets.json").is_file() {
            return Err(format!("not found: '{name}' has published no TUF metadata"));
        }
        Ok(meta)
    }

    /// The repo name of a resolved metadata dir, `None` for a pin outside
    /// the repo root.
    pub fn repo_name(&self, metadata_dir: &Path) -> Option<String> {
        let rel = metadata_dir.parent()?.strip_prefix(self.repo_root.as_deref()?).ok()?;
        rel.to_str().map(str::to_string)
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct KeysView {
    pub repos: Vec<RepoKeys>,
}

/// One repo's newest root, or why it could not be read.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoKeys {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<RootView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Every repo under `repo_root` that has published TUF metadata. A
/// skeleton or a federated mirror signs nothing here and is left out.
pub fn load_keys(repo_root: &Path) -> Result<KeysView, String> {
    let repos = crate::repos::repo_dirs(repo_root)?
        .into_iter()
        .filter(|(_, dir)| dir.join("metadata/targets.json").is_file())
        .map(|(name, dir)| match load_root(&dir.join("metadata")) {
            Ok(root) => RepoKeys { name, root: Some(root), error: None },
            Err(e) => RepoKeys { name, root: None, error: Some(e) },
        })
        .collect();
    Ok(KeysView { repos })
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TrustView {
    pub metadata_dir: String,
    pub repo: Option<String>,
    pub root: RootView,
    pub snapshot: ChildRoleView,
    pub timestamp: ChildRoleView,
    pub targets: ChildRoleView,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RootView {
    pub filename: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub consistent_snapshot: bool,
    pub signature_count: usize,
    pub roles: Vec<RoleEntry>,
    pub keys: Vec<KeyEntry>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RoleEntry {
    pub name: String,
    pub threshold: u64,
    pub keyids: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct KeyEntry {
    pub keyid: String,
    pub keytype: String,
    pub scheme: String,
    /// First 24 chars of the public key bytes (hex or whatever the
    /// keytype uses). Truncated to keep the wire shape compact;
    /// full bytes are on disk if anyone needs to dig.
    pub public_prefix: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ChildRoleView {
    pub filename: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub signature_count: usize,
    pub meta: Vec<MetaEntry>,
    pub target_count: Option<u64>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct MetaEntry {
    pub name: String,
    pub version: u64,
    pub length: Option<u64>,
    pub sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RootFile {
    signed: RootSigned,
    #[serde(default)]
    signatures: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RootSigned {
    #[serde(default)]
    spec_version: String,
    #[serde(default)]
    version: u64,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    consistent_snapshot: bool,
    #[serde(default)]
    roles: BTreeMap<String, RoleDecl>,
    #[serde(default)]
    keys: BTreeMap<String, KeyDecl>,
}

#[derive(Debug, Deserialize)]
struct RoleDecl {
    #[serde(default)]
    threshold: u64,
    #[serde(default)]
    keyids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct KeyDecl {
    #[serde(default)]
    keytype: String,
    #[serde(default)]
    scheme: String,
    #[serde(default)]
    keyval: KeyVal,
}

#[derive(Debug, Default, Deserialize)]
struct KeyVal {
    #[serde(default)]
    public: String,
}

#[derive(Debug, Deserialize)]
struct ChildFile {
    signed: ChildSigned,
    #[serde(default)]
    signatures: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ChildSigned {
    #[serde(default)]
    spec_version: String,
    #[serde(default)]
    version: u64,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    meta: BTreeMap<String, MetaDecl>,
    #[serde(default)]
    targets: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct MetaDecl {
    #[serde(default)]
    version: u64,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    hashes: BTreeMap<String, String>,
}

pub fn load_view(metadata_dir: &Path) -> Result<TrustView, String> {
    let root = load_root(metadata_dir)?;
    let snapshot = load_child(metadata_dir, "snapshot.json")?;
    let timestamp = load_child(metadata_dir, "timestamp.json")?;
    let targets = load_child(metadata_dir, "targets.json")?;
    Ok(TrustView {
        metadata_dir: metadata_dir.display().to_string(),
        repo: None,
        root,
        snapshot,
        timestamp,
        targets,
    })
}

fn load_root(metadata_dir: &Path) -> Result<RootView, String> {
    let (filename, path) = find_latest_root(metadata_dir)?;
    let raw = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let parsed: RootFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", path.display()))?;
    let signed = parsed.signed;
    let roles = signed
        .roles
        .into_iter()
        .map(|(name, decl)| RoleEntry {
            name,
            threshold: decl.threshold,
            keyids: decl.keyids,
        })
        .collect();
    let keys = signed
        .keys
        .into_iter()
        .map(|(keyid, decl)| KeyEntry {
            keyid,
            keytype: decl.keytype,
            scheme: decl.scheme,
            public_prefix: truncate(&decl.keyval.public, 24),
        })
        .collect();
    Ok(RootView {
        filename,
        spec_version: signed.spec_version,
        version: signed.version,
        expires: signed.expires,
        consistent_snapshot: signed.consistent_snapshot,
        signature_count: parsed.signatures.len(),
        roles,
        keys,
    })
}

fn load_child(metadata_dir: &Path, filename: &str) -> Result<ChildRoleView, String> {
    let path = metadata_dir.join(filename);
    if !path.is_file() {
        return Err(format!("{} does not exist", path.display()));
    }
    let raw = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let parsed: ChildFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", path.display()))?;
    let signed = parsed.signed;
    let meta: Vec<MetaEntry> = signed
        .meta
        .into_iter()
        .map(|(name, decl)| MetaEntry {
            name,
            version: decl.version,
            length: decl.length,
            sha256: decl.hashes.get("sha256").cloned(),
        })
        .collect();
    let target_count = if filename == "targets.json" {
        Some(signed.targets.len() as u64)
    } else {
        None
    };
    Ok(ChildRoleView {
        filename: filename.to_string(),
        spec_version: signed.spec_version,
        version: signed.version,
        expires: signed.expires,
        signature_count: parsed.signatures.len(),
        meta,
        target_count,
    })
}

/// The highest `<N>` of a `<N>.root.json` in `metadata_dir`.
pub(crate) fn latest_root_version(metadata_dir: &Path) -> Option<u64> {
    let (name, _) = find_latest_root(metadata_dir).ok()?;
    name.strip_suffix(".root.json")?.parse().ok()
}

/// Scan for `<N>.root.json`, return (filename, full path) for the
/// highest N. With `consistent_snapshot = true` only root carries
/// a version prefix; if none are present, fall back to plain
/// `root.json` for completeness.
fn find_latest_root(metadata_dir: &Path) -> Result<(String, PathBuf), String> {
    let entries = std::fs::read_dir(metadata_dir)
        .map_err(|e| format!("read_dir {}: {e}", metadata_dir.display()))?;
    let mut best: Option<(u64, String, PathBuf)> = None;
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Some(prefix) = name.strip_suffix(".root.json") else {
            continue;
        };
        let Ok(n) = prefix.parse::<u64>() else {
            continue;
        };
        let p = entry.path();
        match &best {
            Some((bn, _, _)) if *bn >= n => {}
            _ => best = Some((n, name, p)),
        }
    }
    if let Some((_, name, p)) = best {
        return Ok((name, p));
    }
    let fallback = metadata_dir.join("root.json");
    if fallback.is_file() {
        return Ok(("root.json".into(), fallback));
    }
    Err(format!(
        "no <N>.root.json or root.json under {}",
        metadata_dir.display()
    ))
}

fn truncate(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        None => s.to_string(),
        Some((at, _)) => format!("{}...", &s[..at]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_metadata_dir_is_served_verbatim() {
        let pin = PathBuf::from("/srv/repos/Base/metadata");
        let lt = LocalTrust { metadata_dir: Some(Arc::new(pin.clone())), repo_root: None };
        assert_eq!(lt.resolve(), Some(pin));
        assert_eq!(LocalTrust::default().resolve(), None);
    }

    #[test]
    fn truncate_cuts_hex_at_n_chars() {
        assert_eq!(truncate(&"a".repeat(30), 24), format!("{}...", "a".repeat(24)));
        assert_eq!(truncate(&"a".repeat(24), 24), "a".repeat(24));
    }

    #[test]
    fn truncate_does_not_split_a_multibyte_char() {
        let s = format!("{}\u{e9}{}", "a".repeat(23), "b".repeat(10));
        assert_eq!(truncate(&s, 24), format!("{}\u{e9}...", "a".repeat(23)));
        assert_eq!(truncate("\u{e9}\u{e9}", 24), "\u{e9}\u{e9}");
    }

    #[test]
    fn load_child_reports_a_missing_file() {
        let d = tempfile::tempdir().unwrap();
        let err = load_child(d.path(), "snapshot.json").unwrap_err();
        assert!(err.ends_with("snapshot.json does not exist"), "{err}");
    }

    #[test]
    fn load_child_reports_bad_json_and_a_wrong_typed_field() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("snapshot.json"), "{ not json").unwrap();
        let err = load_child(d.path(), "snapshot.json").unwrap_err();
        assert!(err.starts_with("parse "), "{err}");
        std::fs::write(
            d.path().join("timestamp.json"),
            r#"{"signed":{"version":"seven","expires":"x","meta":{}},"signatures":[]}"#,
        )
        .unwrap();
        let err = load_child(d.path(), "timestamp.json").unwrap_err();
        assert!(err.starts_with("parse "), "{err}");
    }

    #[test]
    fn find_latest_root_orders_numerically_and_skips_non_numeric_names() {
        let d = tempfile::tempdir().unwrap();
        for f in ["2.root.json", "10.root.json", "9.root.json", "x.root.json", "root.json"] {
            std::fs::write(d.path().join(f), "{}").unwrap();
        }
        assert_eq!(find_latest_root(d.path()).unwrap().0, "10.root.json");
    }

    #[test]
    fn find_latest_root_falls_back_to_plain_root_json() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("x.root.json"), "{}").unwrap();
        std::fs::write(d.path().join("root.json"), "{}").unwrap();
        assert_eq!(find_latest_root(d.path()).unwrap().0, "root.json");
    }

    #[test]
    fn find_latest_root_errors_on_an_empty_or_missing_dir() {
        let d = tempfile::tempdir().unwrap();
        let err = find_latest_root(d.path()).unwrap_err();
        assert!(err.starts_with("no <N>.root.json"), "{err}");
        let err = find_latest_root(&d.path().join("gone")).unwrap_err();
        assert!(err.starts_with("read_dir "), "{err}");
    }

    fn write_dev_tree(dir: &Path) {
        std::fs::write(
            dir.join("1.root.json"),
            r#"{
              "signed": {
                "_type": "root",
                "spec_version": "1.0.30",
                "version": 1,
                "expires": "2099-01-01T00:00:00Z",
                "consistent_snapshot": true,
                "keys": {
                  "abc123": {"keytype": "ed25519", "scheme": "ed25519",
                             "keyval": {"public": "7974986891bf636304abb85bfeedfacecafe"}}
                },
                "roles": {
                  "root":      {"threshold": 1, "keyids": ["abc123"]},
                  "snapshot":  {"threshold": 1, "keyids": ["abc123"]},
                  "targets":   {"threshold": 1, "keyids": ["abc123"]},
                  "timestamp": {"threshold": 1, "keyids": ["abc123"]}
                }
              },
              "signatures": [{"keyid": "abc123", "sig": "deadbeef"}]
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("snapshot.json"),
            r#"{
              "signed": {
                "_type": "snapshot",
                "spec_version": "1.0.30",
                "version": 7,
                "expires": "2099-01-01T00:00:00Z",
                "meta": {"targets.json": {"version": 7, "length": 4573, "hashes": {"sha256": "ee"}}}
              },
              "signatures": [{"keyid": "abc123", "sig": "00"}]
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("timestamp.json"),
            r#"{
              "signed": {
                "_type": "timestamp",
                "spec_version": "1.0.30",
                "version": 7,
                "expires": "2099-01-01T00:00:00Z",
                "meta": {"snapshot.json": {"version": 7, "length": 468, "hashes": {"sha256": "ff"}}}
              },
              "signatures": [{"keyid": "abc123", "sig": "00"}]
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("targets.json"),
            r#"{
              "signed": {
                "_type": "targets",
                "spec_version": "1.0.30",
                "version": 7,
                "expires": "2099-01-01T00:00:00Z",
                "targets": {
                  "pkgs/a/bin/1/1/x86_64/pkg-meta": {"length": 10, "hashes": {"sha256": "ab"}},
                  "pkgs/b/bin/1/1/x86_64/pkg-meta": {"length": 20, "hashes": {"sha256": "cd"}}
                }
              },
              "signatures": [{"keyid": "abc123", "sig": "00"}]
            }"#,
        )
        .unwrap();
    }

    #[test]
    fn rejects_when_no_root_present() {
        let tmp = tempfile::tempdir().unwrap();
        let err = load_view(tmp.path()).unwrap_err();
        assert!(err.contains("no <N>.root.json"), "got: {err}");
    }

    #[test]
    fn picks_highest_root_version() {
        let tmp = tempfile::tempdir().unwrap();
        write_dev_tree(tmp.path());
        // Add a stale lower-versioned root + a higher one.
        std::fs::write(tmp.path().join("3.root.json"), std::fs::read(tmp.path().join("1.root.json")).unwrap()).unwrap();
        std::fs::write(tmp.path().join("2.root.json"), std::fs::read(tmp.path().join("1.root.json")).unwrap()).unwrap();
        let (name, _) = find_latest_root(tmp.path()).unwrap();
        assert_eq!(name, "3.root.json");
    }

    #[test]
    fn projects_full_trust_shape() {
        let tmp = tempfile::tempdir().unwrap();
        write_dev_tree(tmp.path());
        let v = load_view(tmp.path()).unwrap();

        assert_eq!(v.root.filename, "1.root.json");
        assert_eq!(v.root.version, 1);
        assert!(v.root.consistent_snapshot);
        assert_eq!(v.root.signature_count, 1);
        assert_eq!(v.root.roles.len(), 4);
        assert_eq!(v.root.keys.len(), 1);
        let key = &v.root.keys[0];
        assert_eq!(key.keyid, "abc123");
        assert_eq!(key.scheme, "ed25519");
        assert!(key.public_prefix.ends_with("..."));

        assert_eq!(v.snapshot.version, 7);
        assert_eq!(v.snapshot.meta.len(), 1);
        assert_eq!(v.snapshot.meta[0].name, "targets.json");
        assert_eq!(v.snapshot.meta[0].sha256.as_deref(), Some("ee"));

        assert_eq!(v.timestamp.meta.len(), 1);
        assert_eq!(v.timestamp.meta[0].name, "snapshot.json");

        assert_eq!(v.targets.meta.len(), 0);
        assert_eq!(v.targets.target_count, Some(2));
    }

    #[test]
    fn rejects_when_snapshot_missing() {
        let tmp = tempfile::tempdir().unwrap();
        write_dev_tree(tmp.path());
        std::fs::remove_file(tmp.path().join("snapshot.json")).unwrap();
        let err = load_view(tmp.path()).unwrap_err();
        assert!(err.contains("snapshot.json"), "got: {err}");
    }

    fn published(root: &Path, name: &str) -> PathBuf {
        let meta = root.join(name).join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        write_dev_tree(&meta);
        meta
    }

    #[test]
    fn resolve_repo_takes_a_streamed_name_and_refuses_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = published(tmp.path(), "Sandcastle/Common");
        std::fs::create_dir_all(tmp.path().join("Seed/metadata")).unwrap();
        let lt = LocalTrust { metadata_dir: None, repo_root: Some(Arc::new(tmp.path().into())) };
        assert_eq!(lt.resolve_repo("Sandcastle/Common").unwrap(), meta);
        assert_eq!(lt.repo_name(&meta).as_deref(), Some("Sandcastle/Common"));
        for bad in ["Seed", "Sandcastle/Base", "../etc", "a/b/c"] {
            let err = lt.resolve_repo(bad).unwrap_err();
            assert!(err.starts_with("not found:"), "{bad}: {err}");
        }
        assert!(LocalTrust::default().resolve_repo("Base").unwrap_err().starts_with("not found:"));
    }

    #[test]
    fn a_pin_outside_the_repo_root_has_no_repo_name() {
        let lt = LocalTrust { metadata_dir: None, repo_root: Some(Arc::new("/srv/repos".into())) };
        assert_eq!(lt.repo_name(Path::new("/elsewhere/Base/metadata")), None);
        assert_eq!(LocalTrust::default().repo_name(Path::new("/srv/repos/Base/metadata")), None);
    }

    #[test]
    fn load_keys_lists_each_published_root_and_why_one_failed() {
        let tmp = tempfile::tempdir().unwrap();
        published(tmp.path(), "Sandcastle/Base");
        let common = published(tmp.path(), "Sandcastle/Common");
        let root = std::fs::read_to_string(common.join("1.root.json")).unwrap();
        std::fs::write(common.join("2.root.json"), root.replace("abc123", "def456")).unwrap();
        let broken = published(tmp.path(), "Buildroot-6.4");
        std::fs::remove_file(broken.join("1.root.json")).unwrap();
        std::fs::create_dir_all(tmp.path().join("Seed/metadata")).unwrap();

        let v = load_keys(tmp.path()).unwrap();
        let names: Vec<&str> = v.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Buildroot-6.4", "Sandcastle/Base", "Sandcastle/Common"]);
        assert!(v.repos[0].root.is_none());
        assert!(v.repos[0].error.as_deref().unwrap().contains("no <N>.root.json"));
        let keyids = |i: usize| {
            let r = v.repos[i].root.as_ref().unwrap();
            (r.version, r.roles[0].keyids.clone())
        };
        assert_eq!(keyids(1), (1, vec!["abc123".to_string()]));
        assert_eq!(keyids(2), (1, vec!["def456".to_string()]));
        assert_eq!(v.repos[2].root.as_ref().unwrap().filename, "2.root.json");
    }

    #[test]
    fn load_keys_errors_on_a_missing_repo_root() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(load_keys(&tmp.path().join("gone")).unwrap_err().starts_with("read_dir "));
    }

    #[test]
    fn rejects_malformed_root_json() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("1.root.json"), "not json").unwrap();
        let err = load_view(tmp.path()).unwrap_err();
        assert!(err.contains("parse"), "got: {err}");
    }
}
