//! Local-packages read endpoint.
//!
//! `GET /local/packages` -- not proxied; dispatch-web reads the
//! stage repo's TUF `targets.json` directly (no fetch through the
//! dispatcher, no network) and projects it into a grouped wire
//! shape: package -> subpackage -> versions.
//!
//! Schema knowledge here is intentionally narrow: we only parse the
//! `signed.targets` map and group target paths of the form
//! `pkgs/<name>/<sub>/<ver>/<rel>/<arch>/pkg-meta`.
//!
//! Non-`pkgs/...` entries are silently skipped -- they belong to
//! other publishers (composer outputs, image manifests) that future
//! views will surface separately. The signature block is not
//! verified here: the catalog view already validates the
//! catalog->trust-root chain, and `targets.json` lives inside that
//! same root. A standalone TUF verify pass belongs in a future
//! "trust" view alongside `root.json` / `snapshot.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Read-side handle threaded into the server. `metadata_dir` is
/// the absolute path to the stage repo's `metadata/` directory.
/// `None` when no `--stage-repo` was supplied and the conventional
/// `<data-dir>/repo/stage-dev/metadata/` is absent.
#[derive(Clone, Default)]
pub struct LocalPackages {
    pub metadata_dir: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackagesView {
    pub metadata_dir: String,
    pub tuf_version: u64,
    pub tuf_expires: String,
    pub packages: Vec<PackageView>,
    pub totals: Totals,
    pub skipped_targets: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct Totals {
    pub packages: u64,
    pub subpackages: u64,
    pub versions: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackageView {
    pub name: String,
    pub subpackages: Vec<SubpackageView>,
    pub total_versions: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SubpackageView {
    pub name: String,
    pub versions: Vec<VersionView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct VersionView {
    pub version: String,
    pub release: String,
    pub arch: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
struct TargetsFile {
    signed: TargetsSigned,
}

#[derive(Debug, Deserialize)]
struct TargetsSigned {
    #[serde(default)]
    version: u64,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    targets: BTreeMap<String, TargetMeta>,
}

#[derive(Debug, Deserialize)]
struct TargetMeta {
    #[serde(default)]
    length: u64,
    #[serde(default)]
    hashes: BTreeMap<String, String>,
}

pub fn load_view(metadata_dir: &Path) -> Result<PackagesView, String> {
    let targets_path = metadata_dir.join("targets.json");
    if !targets_path.is_file() {
        return Err(format!(
            "targets.json {} does not exist (is the stage repo populated?)",
            targets_path.display()
        ));
    }
    let raw = std::fs::read(&targets_path)
        .map_err(|e| format!("read {}: {e}", targets_path.display()))?;
    let parsed: TargetsFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", targets_path.display()))?;
    Ok(project(metadata_dir, parsed))
}

fn project(metadata_dir: &Path, file: TargetsFile) -> PackagesView {
    let mut grouped: BTreeMap<String, BTreeMap<String, Vec<VersionView>>> = BTreeMap::new();
    let mut skipped: u64 = 0;

    for (path, meta) in file.signed.targets {
        match parse_target_path(&path) {
            Some((name, sub, ver, rel, arch)) => {
                let sha256 = meta
                    .hashes
                    .get("sha256")
                    .cloned()
                    .unwrap_or_default();
                grouped
                    .entry(name.to_string())
                    .or_default()
                    .entry(sub)
                    .or_default()
                    .push(VersionView {
                        version: ver.to_string(),
                        release: rel.to_string(),
                        arch: arch.to_string(),
                        size: meta.length,
                        sha256,
                    });
            }
            None => skipped += 1,
        }
    }

    let mut packages: Vec<PackageView> = grouped
        .into_iter()
        .map(|(name, subs)| {
            let subpackages: Vec<SubpackageView> = subs
                .into_iter()
                .map(|(sub_name, mut versions)| {
                    versions.sort_by(|a, b| {
                        b.version
                            .cmp(&a.version)
                            .then(b.release.cmp(&a.release))
                            .then(a.arch.cmp(&b.arch))
                    });
                    SubpackageView {
                        name: sub_name,
                        versions,
                    }
                })
                .collect();
            let total_versions = subpackages.iter().map(|s| s.versions.len() as u64).sum();
            PackageView {
                name,
                subpackages,
                total_versions,
            }
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name));

    let totals = Totals {
        packages: packages.len() as u64,
        subpackages: packages.iter().map(|p| p.subpackages.len() as u64).sum(),
        versions: packages.iter().map(|p| p.total_versions).sum(),
    };

    PackagesView {
        metadata_dir: metadata_dir.display().to_string(),
        tuf_version: file.signed.version,
        tuf_expires: file.signed.expires,
        packages,
        totals,
        skipped_targets: skipped,
    }
}

/// Parse `pkgs/<name>/<sub...>/<ver>/<rel>/<arch>/pkg-meta`.
/// The subpackage segment is variable-length: callers like the
/// translation slices use `lang/<locale>` as the subpackage,
/// producing one extra path component. We anchor on the leaf
/// (`pkg-meta`) and the three positional segments before it
/// (arch / release / version), so anything in the middle becomes
/// `<name>/<sub joined by "/">`. Returns None for any other shape.
fn parse_target_path(path: &str) -> Option<(&str, String, &str, &str, &str)> {
    let segs: Vec<&str> = path.split('/').collect();
    if segs.first().copied()? != "pkgs" {
        return None;
    }
    if segs.last().copied()? != "pkg-meta" {
        return None;
    }
    // Minimum shape: pkgs / name / sub / ver / rel / arch / pkg-meta
    // = 7 segments. Extra middle segments belong to the subpackage.
    if segs.len() < 7 {
        return None;
    }
    let arch = segs[segs.len() - 2];
    let rel = segs[segs.len() - 3];
    let ver = segs[segs.len() - 4];
    let name = segs[1];
    let sub_segs = &segs[2..segs.len() - 4];
    if sub_segs.is_empty() {
        return None;
    }
    let sub = sub_segs.join("/");
    if [name, sub.as_str(), ver, rel, arch].iter().any(|s| s.is_empty()) {
        return None;
    }
    Some((name, sub, ver, rel, arch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_targets_json() {
        let tmp = tempfile::tempdir().unwrap();
        let err = load_view(tmp.path()).unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn rejects_malformed_targets_json() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("targets.json"), "not json").unwrap();
        let err = load_view(tmp.path()).unwrap_err();
        assert!(err.contains("parse"), "got: {err}");
    }

    #[test]
    fn groups_target_paths_by_package_and_subpackage() {
        let tmp = tempfile::tempdir().unwrap();
        let body = r#"{
          "signed": {
            "_type": "targets",
            "version": 7,
            "expires": "2099-01-01T00:00:00Z",
            "targets": {
              "pkgs/hello/main/1.0.0/1/x86_64/pkg-meta":   {"length": 917,  "hashes": {"sha256": "aa"}},
              "pkgs/m4/main/1.4.19/1/x86_64/pkg-meta":     {"length": 1825, "hashes": {"sha256": "bb"}},
              "pkgs/m4/doc/1.4.19/1/x86_64/pkg-meta":      {"length": 995,  "hashes": {"sha256": "cc"}},
              "pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta":  {"length": 1032, "hashes": {"sha256": "dd"}}
            }
          },
          "signatures": []
        }"#;
        std::fs::write(tmp.path().join("targets.json"), body).unwrap();

        let v = load_view(tmp.path()).unwrap();
        assert_eq!(v.tuf_version, 7);
        assert_eq!(v.tuf_expires, "2099-01-01T00:00:00Z");
        assert_eq!(v.totals.packages, 2);
        // hello has 1 subpackage; m4 has main, doc, lang/bg.
        // The "lang/bg" target collapses into subpackage "lang", so
        // m4 ends with subpackages = {doc, lang, main} but the
        // current parser treats the third path segment as the
        // subpackage atom: doc, lang, main -> 3 subpackages.
        // (We don't try to flatten "lang/<locale>" -- locales are a
        // subpackage class, not part of the version tuple.)
        // m4 contributes three subpackages: doc, lang/bg, main.
        // lang/<locale> uses a multi-segment subpackage name -- we
        // anchor on the leaf and treat anything between <name> and
        // <version> as the subpackage atom (joined by "/").
        let m4 = v.packages.iter().find(|p| p.name == "m4").unwrap();
        let sub_names: Vec<&str> =
            m4.subpackages.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(sub_names, vec!["doc", "lang/bg", "main"]);
        assert_eq!(m4.total_versions, 3);
        assert_eq!(v.totals.subpackages, 4);
        assert_eq!(v.totals.versions, 4);
    }

    #[test]
    fn skips_non_pkgs_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let body = r#"{
          "signed": {
            "_type": "targets",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "targets": {
              "pkgs/a/main/1.0/1/x86_64/pkg-meta": {"length": 10, "hashes": {"sha256": "ff"}},
              "compose/manifest.json":             {"length": 20, "hashes": {"sha256": "ee"}},
              "pkgs/bad-shape":                    {"length": 30, "hashes": {"sha256": "dd"}}
            }
          },
          "signatures": []
        }"#;
        std::fs::write(tmp.path().join("targets.json"), body).unwrap();
        let v = load_view(tmp.path()).unwrap();
        assert_eq!(v.totals.packages, 1);
        assert_eq!(v.skipped_targets, 2);
    }

    #[test]
    fn sorts_versions_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let body = r#"{
          "signed": {
            "_type": "targets",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "targets": {
              "pkgs/x/main/1.0.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "a"}},
              "pkgs/x/main/1.0.0/2/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "b"}},
              "pkgs/x/main/0.9.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "c"}}
            }
          },
          "signatures": []
        }"#;
        std::fs::write(tmp.path().join("targets.json"), body).unwrap();
        let v = load_view(tmp.path()).unwrap();
        let versions = &v.packages[0].subpackages[0].versions;
        assert_eq!(versions.len(), 3);
        assert_eq!((versions[0].version.as_str(), versions[0].release.as_str()), ("1.0.0", "2"));
        assert_eq!((versions[1].version.as_str(), versions[1].release.as_str()), ("1.0.0", "1"));
        assert_eq!((versions[2].version.as_str(), versions[2].release.as_str()), ("0.9.0", "1"));
    }

    #[test]
    fn parse_target_path_rejects_wrong_leaf() {
        assert!(parse_target_path("pkgs/a/main/1/1/x86_64/junk").is_none());
        assert!(parse_target_path("pkgs/a/main/1/1/x86_64").is_none());
        assert!(parse_target_path("composer/x").is_none());
    }

    #[test]
    fn parse_target_path_accepts_multi_segment_subpackage() {
        let (name, sub, ver, rel, arch) =
            parse_target_path("pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta").unwrap();
        assert_eq!(name, "m4");
        assert_eq!(sub, "lang/bg");
        assert_eq!((ver, rel, arch), ("1.4.19", "1", "x86_64"));
    }
}
