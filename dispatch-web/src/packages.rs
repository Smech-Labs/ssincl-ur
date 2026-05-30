//! Local-packages read endpoint.
//!
//! `GET /local/packages` -- not proxied; dispatch-web reads each
//! configured stage repo's TUF `targets.json` directly (no fetch
//! through the dispatcher, no network) and projects it into a
//! grouped wire shape: package -> subpackage -> versions. Each
//! version row carries the source repo name so the SPA can label
//! cross-repo views.
//!
//! Two source modes:
//!
//! - **Multi-repo (default).** When `LocalPackages.repo_root` is
//!   set (every trivial-startup data tree), enumerates every
//!   immediate child of `<repo_root>` carrying
//!   `metadata/targets.json` and unions their target lists. The
//!   handler accepts `?repo=<name>` to narrow to one repo.
//! - **Override (legacy).** When `--stage-repo <path>` was passed
//!   and `repo_root` is unset, the single `metadata_dir` is used
//!   and the repo name is derived from the parent directory's
//!   basename (or `unknown` if the path is unusual).
//!
//! Schema knowledge is intentionally narrow: only `signed.targets`
//! is parsed. Target paths of the form
//! `pkgs/<name>/<sub>/<ver>/<rel>/<arch>/pkg-meta` group into the
//! tree; anything else lands in `skipped_targets`. Signatures are
//! not verified here -- the catalog view validates the
//! catalog->trust-root chain, and the dedicated `/local/trust`
//! endpoint covers TUF role verification.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Read-side handle threaded into the server.
///
/// - `repo_root` drives the multi-repo enumeration used by the
///   normal `/local/packages` flow.
/// - `metadata_dir` is the legacy single-repo pin used by
///   `--stage-repo` overrides and the `/contents` drill-down.
///
/// Both `None` disables the endpoint; either-or-both set wires the
/// available modes (the handler picks).
#[derive(Clone, Default)]
pub struct LocalPackages {
    pub metadata_dir: Option<Arc<PathBuf>>,
    pub repo_root: Option<Arc<PathBuf>>,
    /// Scratch-publish root (`<data-dir>/repo/scratch/`). When set,
    /// the `/contents` endpoint accepts `?scratch=<job_id>` to read
    /// pkg-meta from `<scratch_root>/<job_id>/` instead of the stage
    /// repo -- used by the designer target page to show the build
    /// outputs that led to a promotion proposal before promotion
    /// actually copies them into the stage repo.
    pub scratch_root: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackagesView {
    pub repos_included: Vec<RepoInclusionView>,
    pub packages: Vec<PackageView>,
    pub totals: Totals,
    pub skipped_targets: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoInclusionView {
    pub name: String,
    pub metadata_dir: String,
    pub tuf_version: u64,
    pub tuf_expires: String,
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
    pub repo: String,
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

/// One stage repo's metadata dir + the logical name to tag rows
/// with.
pub struct RepoSpec<'a> {
    pub name: &'a str,
    pub metadata_dir: &'a Path,
}

/// Load + project. `repos` may carry one entry (single-repo case)
/// or many (multi-repo aggregate). When empty, returns an empty
/// PackagesView -- callers usually filter that case earlier.
pub fn load_view(repos: &[RepoSpec<'_>]) -> Result<PackagesView, String> {
    let mut grouped: BTreeMap<String, BTreeMap<String, Vec<VersionView>>> = BTreeMap::new();
    let mut skipped_targets: u64 = 0;
    let mut repos_included: Vec<RepoInclusionView> = Vec::new();
    for spec in repos {
        let (incl, parsed) = read_repo(spec)?;
        repos_included.push(incl);
        absorb(parsed, spec.name, &mut grouped, &mut skipped_targets);
    }
    Ok(finalise(repos_included, grouped, skipped_targets))
}

fn read_repo(spec: &RepoSpec<'_>) -> Result<(RepoInclusionView, TargetsFile), String> {
    let targets_path = spec.metadata_dir.join("targets.json");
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
    Ok((
        RepoInclusionView {
            name: spec.name.to_string(),
            metadata_dir: spec.metadata_dir.display().to_string(),
            tuf_version: parsed.signed.version,
            tuf_expires: parsed.signed.expires.clone(),
        },
        parsed,
    ))
}

fn absorb(
    file: TargetsFile,
    repo: &str,
    grouped: &mut BTreeMap<String, BTreeMap<String, Vec<VersionView>>>,
    skipped: &mut u64,
) {
    for (path, meta) in file.signed.targets {
        match parse_target_path(&path) {
            Some((name, sub, ver, rel, arch)) => {
                let sha256 = meta.hashes.get("sha256").cloned().unwrap_or_default();
                grouped
                    .entry(name.to_string())
                    .or_default()
                    .entry(sub)
                    .or_default()
                    .push(VersionView {
                        repo: repo.to_string(),
                        version: ver.to_string(),
                        release: rel.to_string(),
                        arch: arch.to_string(),
                        size: meta.length,
                        sha256,
                    });
            }
            None => *skipped += 1,
        }
    }
}

fn finalise(
    repos_included: Vec<RepoInclusionView>,
    grouped: BTreeMap<String, BTreeMap<String, Vec<VersionView>>>,
    skipped_targets: u64,
) -> PackagesView {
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
                            .then(a.repo.cmp(&b.repo))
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
        repos_included,
        packages,
        totals,
        skipped_targets,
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
    // On disk the subpkg components are repo_layout-encoded
    // (lang/en\x40boldquot); the wire/SPA speaks the logical name
    // (lang/en@boldquot). Decode so it matches /local/scratch.
    let sub = repo_layout::decode_subpkg_path(&sub_segs.join("/")).ok()?;
    if [name, sub.as_str(), ver, rel, arch].iter().any(|s| s.is_empty()) {
        return None;
    }
    Some((name, sub, ver, rel, arch))
}

/// Derive a logical repo name from a stage repo's metadata dir path.
/// `/.../repo/stage-dev/metadata/` -> `"stage-dev"`. Used by the
/// `--stage-repo` override flow where no catalog-declared name is
/// available.
pub fn name_from_metadata_dir(metadata_dir: &Path) -> String {
    metadata_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_targets(dir: &Path, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("targets.json"), body).unwrap();
    }

    const TARGETS_M4: &str = r#"{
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

    const TARGETS_GLIBC_OLDER: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 4,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/glibc-compat/main/2.31/1/x86_64/pkg-meta": {"length": 100, "hashes": {"sha256": "ee"}}
        }
      },
      "signatures": []
    }"#;

    const TARGETS_GLIBC_NEWER: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 9,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/glibc-compat/main/2.39/1/x86_64/pkg-meta": {"length": 200, "hashes": {"sha256": "ff"}}
        }
      },
      "signatures": []
    }"#;

    #[test]
    fn rejects_missing_targets_json() {
        let tmp = tempfile::tempdir().unwrap();
        let err = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn rejects_malformed_targets_json() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("targets.json"), "not json").unwrap();
        let err = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap_err();
        assert!(err.contains("parse"), "got: {err}");
    }

    #[test]
    fn groups_target_paths_by_package_and_subpackage_with_repo() {
        let tmp = tempfile::tempdir().unwrap();
        write_targets(tmp.path(), TARGETS_M4);
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        assert_eq!(v.repos_included.len(), 1);
        assert_eq!(v.repos_included[0].name, "stage-dev");
        assert_eq!(v.repos_included[0].tuf_version, 7);
        assert_eq!(v.totals.packages, 2);
        let m4 = v.packages.iter().find(|p| p.name == "m4").unwrap();
        let sub_names: Vec<&str> = m4.subpackages.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(sub_names, vec!["doc", "lang/bg", "main"]);
        for sub in &m4.subpackages {
            for ver in &sub.versions {
                assert_eq!(ver.repo, "stage-dev");
            }
        }
    }

    #[test]
    fn aggregates_versions_across_repos_with_repo_tag() {
        let dev_dir = tempfile::tempdir().unwrap();
        let gnome_dir = tempfile::tempdir().unwrap();
        write_targets(dev_dir.path(), TARGETS_GLIBC_NEWER);
        write_targets(gnome_dir.path(), TARGETS_GLIBC_OLDER);

        let v = load_view(&[
            RepoSpec {
                name: "stage-dev",
                metadata_dir: dev_dir.path(),
            },
            RepoSpec {
                name: "stage-gnome",
                metadata_dir: gnome_dir.path(),
            },
        ])
        .unwrap();
        let glibc = v.packages.iter().find(|p| p.name == "glibc-compat").unwrap();
        let main = glibc.subpackages.iter().find(|s| s.name == "main").unwrap();
        assert_eq!(main.versions.len(), 2);
        // Newest version first; repo tag is preserved on each row so
        // a UI can show the overlay relationship.
        assert_eq!(main.versions[0].version, "2.39");
        assert_eq!(main.versions[0].repo, "stage-dev");
        assert_eq!(main.versions[1].version, "2.31");
        assert_eq!(main.versions[1].repo, "stage-gnome");
        // repos_included carries both entries with their own TUF
        // metadata so the SPA can show per-repo health up front.
        let names: Vec<&str> = v.repos_included.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["stage-dev", "stage-gnome"]);
    }

    #[test]
    fn skips_non_pkgs_targets() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("targets.json"),
            r#"{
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
            }"#,
        )
        .unwrap();
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        assert_eq!(v.totals.packages, 1);
        assert_eq!(v.skipped_targets, 2);
    }

    #[test]
    fn sorts_versions_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("targets.json"),
            r#"{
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
            }"#,
        )
        .unwrap();
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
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

    #[test]
    fn parse_target_path_decodes_locale_modifier_subpkg() {
        // On disk the subpkg dir is repo_layout-encoded; the wire/SPA
        // must surface the logical lang/en@boldquot so its contents
        // link round-trips through the renderer (which re-encodes).
        let on_disk = repo_layout::encode_subpkg_path("lang/en@boldquot");
        assert_eq!(on_disk, "lang/en\\x40boldquot");
        let path = format!("pkgs/elfutils/{on_disk}/0.190/1/x86_64/pkg-meta");
        let (name, sub, ver, rel, arch) = parse_target_path(&path).unwrap();
        assert_eq!(name, "elfutils");
        assert_eq!(sub, "lang/en@boldquot");
        assert_eq!((ver, rel, arch), ("0.190", "1", "x86_64"));
    }

    #[test]
    fn name_from_metadata_dir_takes_parent_basename() {
        assert_eq!(
            name_from_metadata_dir(Path::new("/data/repo/stage-dev/metadata")),
            "stage-dev"
        );
        // Empty/odd path falls back to "unknown" rather than panicking.
        assert_eq!(name_from_metadata_dir(Path::new("metadata")), "unknown");
    }
}
