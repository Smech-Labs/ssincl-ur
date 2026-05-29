//! Materialize discovered license files into the merged staging
//! tree at `/usr/share/pkg-licenses/<pkgname>/<rel-path>`, so
//! they ship in the package's main subpackage rather than only
//! existing as bare path references in `[license].files`.
//!
//! Future work, explicitly out of scope today: dedup via
//! hardlinks to a canonical
//! `/usr/share/pkg-licenses/spdx/<full-spdx-slug>` tree so two
//! packages with the same `COPYING` text share one inode. This
//! commit lands the per-package install path; the cross-package
//! dedup can be wired later without changing the wire shape.
//!
//! The output of [`inject_license_install`] is both side effects
//! (files written under `merged_root` + `FileEntry` rows
//! appended to `subpackages["main"]`) and a remap the manifest
//! emitter consults to rewrite `[license].files[].path` from
//! the source-relative form (`COPYING`, `gnulib/COPYING`) into
//! the new absolute install form (`/usr/share/pkg-licenses/
//! <pkg>/COPYING`, etc).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use autobuilder_license::LicenseReport;
use pkg_format::{DirectoryEntry, FileEntry, RegularFile};
use sha2::{Digest, Sha256};

use crate::error::Error;

/// Synthesize license-install files in `merged_root` for the
/// package, append entries to the `main` subpackage, and return
/// a `source-relative -> absolute install path` remap the
/// manifest emitter uses to rewrite `[license].files`. Empty
/// `licenses.per_file` is a no-op (returns an empty remap).
pub fn inject_license_install(
    merged_root: &Path,
    source_tree: &Path,
    pkg_name: &str,
    licenses: &LicenseReport,
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
) -> Result<HashMap<PathBuf, String>, Error> {
    if licenses.per_file.is_empty() {
        return Ok(HashMap::new());
    }

    let base = format!("/usr/share/pkg-licenses/{pkg_name}");
    let base_fs = merged_root.join("usr").join("share").join("pkg-licenses").join(pkg_name);

    let mut new_entries: Vec<FileEntry> = Vec::new();
    let mut dir_seen: BTreeSet<String> = BTreeSet::new();
    let mut remap: HashMap<PathBuf, String> = HashMap::new();

    // Standard parent dirs. Multiple packages legitimately
    // co-own /usr, /usr/share, /usr/share/pkg-licenses -- the
    // install layer reconciles per-path mode/owner.
    for p in ["/usr", "/usr/share", "/usr/share/pkg-licenses", base.as_str()] {
        if dir_seen.insert(p.to_string()) {
            new_entries.push(FileEntry::Directory(DirectoryEntry {
                path: p.to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }));
        }
    }
    fs::create_dir_all(&base_fs).map_err(|source| Error::Read {
        path: base_fs.clone(),
        source,
    })?;

    // Deterministic order so canonical manifest bytes don't
    // jiggle between runs.
    let mut sorted: Vec<(&PathBuf, _)> = licenses.per_file.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    for (rel_path, _spdx) in sorted {
        let rel_str = rel_path.to_string_lossy();
        let install_path = format!("{base}/{rel_str}");

        // Intermediate directory entries for any non-flat layout
        // (e.g. `gnulib/COPYING` -> /usr/share/pkg-licenses/
        // <pkg>/gnulib/).
        if let Some(parent_rel) = rel_path.parent() {
            let mut cur_install = base.clone();
            for component in parent_rel.components() {
                if let std::path::Component::Normal(c) = component {
                    cur_install = format!("{cur_install}/{}", c.to_string_lossy());
                    if dir_seen.insert(cur_install.clone()) {
                        new_entries.push(FileEntry::Directory(DirectoryEntry {
                            path: cur_install.clone(),
                            mode: 0o755,
                            uid: 0,
                            gid: 0,
                        }));
                    }
                }
            }
        }

        let src = source_tree.join(rel_path);
        let dest = base_fs.join(rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|source| Error::Read {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::copy(&src, &dest).map_err(|source| Error::Read {
            path: src.clone(),
            source,
        })?;
        let bytes = fs::read(&dest).map_err(|source| Error::Read {
            path: dest.clone(),
            source,
        })?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let sha = format!("{:x}", hasher.finalize());

        new_entries.push(FileEntry::Regular(RegularFile {
            path: install_path.clone(),
            mode: 0o644,
            sha256: sha,
            size: bytes.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }));

        remap.insert(rel_path.clone(), install_path);
    }

    // Append to main, deduping against entries that already exist
    // (the classify pass may have produced /usr or /usr/share
    // already from natural install output).
    let main = subpackages.entry("main".to_string()).or_default();
    let existing: BTreeSet<String> = main.iter().map(|e| e.path().to_string()).collect();
    for entry in new_entries {
        if !existing.contains(entry.path()) {
            main.push(entry);
        }
    }
    main.sort_by(|a, b| a.path().cmp(b.path()));

    Ok(remap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autobuilder_license::{LicenseReport, SpdxExpression};

    fn make_report(files: &[(&str, &str)]) -> LicenseReport {
        let mut per_file = BTreeMap::new();
        for (path, spdx) in files {
            per_file.insert(
                PathBuf::from(*path),
                SpdxExpression::parse(spdx).unwrap(),
            );
        }
        LicenseReport {
            aggregate: SpdxExpression::parse("MIT").unwrap(),
            per_file,
            conflicts: Vec::new(),
            low_confidence: Vec::new(),
        }
    }

    #[test]
    fn empty_per_file_is_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        let report = LicenseReport {
            aggregate: SpdxExpression::parse("MIT").unwrap(),
            per_file: BTreeMap::new(),
            conflicts: Vec::new(),
            low_confidence: Vec::new(),
        };
        let remap = inject_license_install(
            tmp.path(),
            tmp.path(),
            "hello",
            &report,
            &mut subs,
        )
        .unwrap();
        assert!(remap.is_empty());
        assert!(subs.is_empty());
    }

    #[test]
    fn injects_copying_into_main_and_returns_remap() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        let merged = tmp.path().join("merged");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&merged).unwrap();
        fs::write(source.join("COPYING"), "GPL v3 text").unwrap();

        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        let report = make_report(&[("COPYING", "GPL-3.0-or-later")]);

        let remap = inject_license_install(
            &merged,
            &source,
            "hello",
            &report,
            &mut subs,
        )
        .unwrap();

        // Remap: COPYING -> /usr/share/pkg-licenses/hello/COPYING
        assert_eq!(
            remap.get(&PathBuf::from("COPYING")).map(|s| s.as_str()),
            Some("/usr/share/pkg-licenses/hello/COPYING")
        );

        // File copied into merged tree at the new install path.
        let installed = merged.join("usr/share/pkg-licenses/hello/COPYING");
        assert!(installed.is_file());
        assert_eq!(fs::read_to_string(&installed).unwrap(), "GPL v3 text");

        // main subpkg now has dir + regular entries.
        let main = subs.get("main").expect("main subpkg present");
        let paths: Vec<&str> = main.iter().map(|e| e.path()).collect();
        assert!(paths.contains(&"/usr"), "{paths:?}");
        assert!(paths.contains(&"/usr/share"), "{paths:?}");
        assert!(paths.contains(&"/usr/share/pkg-licenses"), "{paths:?}");
        assert!(paths.contains(&"/usr/share/pkg-licenses/hello"), "{paths:?}");
        assert!(
            paths.contains(&"/usr/share/pkg-licenses/hello/COPYING"),
            "{paths:?}"
        );
        // Sorted ascending so canonical bytes are stable.
        let sorted: Vec<&&str> = paths.iter().collect();
        let mut expected = sorted.clone();
        expected.sort();
        assert_eq!(sorted, expected, "main entries should be path-sorted");
    }

    #[test]
    fn handles_subdir_license_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        let merged = tmp.path().join("merged");
        fs::create_dir_all(source.join("gnulib")).unwrap();
        fs::create_dir_all(&merged).unwrap();
        fs::write(source.join("COPYING"), "GPL").unwrap();
        fs::write(source.join("gnulib/COPYING"), "LGPL").unwrap();

        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        let report = make_report(&[
            ("COPYING", "GPL-3.0-or-later"),
            ("gnulib/COPYING", "LGPL-2.0-or-later"),
        ]);

        let remap = inject_license_install(
            &merged,
            &source,
            "patch",
            &report,
            &mut subs,
        )
        .unwrap();

        assert_eq!(remap.len(), 2);
        assert_eq!(
            remap.get(&PathBuf::from("gnulib/COPYING")).unwrap(),
            "/usr/share/pkg-licenses/patch/gnulib/COPYING"
        );
        // Subdir intermediate directory got an entry.
        let main = subs.get("main").unwrap();
        let paths: Vec<&str> = main.iter().map(|e| e.path()).collect();
        assert!(
            paths.contains(&"/usr/share/pkg-licenses/patch/gnulib"),
            "{paths:?}"
        );
        assert!(
            merged.join("usr/share/pkg-licenses/patch/gnulib/COPYING").is_file()
        );
    }

    #[test]
    fn does_not_duplicate_existing_main_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        let merged = tmp.path().join("merged");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&merged).unwrap();
        fs::write(source.join("COPYING"), "MIT text").unwrap();

        // Pre-populate main with /usr already owned (mirrors what
        // classify would do for a build that installed /usr/bin/*).
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert(
            "main".into(),
            vec![FileEntry::Directory(DirectoryEntry {
                path: "/usr".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            })],
        );

        let report = make_report(&[("COPYING", "MIT")]);
        let _ = inject_license_install(&merged, &source, "hello", &report, &mut subs)
            .unwrap();

        let main = subs.get("main").unwrap();
        let usr_count = main.iter().filter(|e| e.path() == "/usr").count();
        assert_eq!(usr_count, 1, "/usr must not be duplicated");
    }

    #[test]
    fn missing_source_file_surfaces_error() {
        // askalono detected something but the file is gone --
        // this would be operator misuse or an intermediate
        // tree mutation. Either way: error loudly rather than
        // silently dropping the license entry.
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        let merged = tmp.path().join("merged");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&merged).unwrap();
        // Don't write COPYING; askalono "claims" it exists.

        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        let report = make_report(&[("COPYING", "MIT")]);
        let err = inject_license_install(&merged, &source, "hello", &report, &mut subs)
            .unwrap_err();
        match err {
            Error::Read { path, .. } => {
                assert!(path.ends_with("COPYING"), "{path:?}");
            }
            other => panic!("expected Error::Read, got {other:?}"),
        }
    }
}
