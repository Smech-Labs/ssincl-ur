//! Materialize discovered license files into the merged staging
//! tree at `/usr/share/pkg-licenses/<pkgname>/<rel-path>`, so
//! they ship in the package's license-anchor subpackage rather
//! than only existing as bare path references in `[license].files`.
//!
//! The anchor is `main` when it carries real (non-skeleton)
//! content, else `[libs]`, else a deterministic fallback (see
//! [`select_license_anchor`]). A pure library's `main` holds only
//! FHS skeleton dirs, so the license lands in `[libs]` and `main`
//! is left to be dropped as empty -- no hollow license-only
//! package. A `devel`-only install reaches that license through
//! the `devel -> libs` soname edge.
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
//! appended to the anchor subpackage) and a remap the manifest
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
/// package, append entries to the license-anchor subpackage
/// (see [`select_license_anchor`]), and return a `source-relative
/// -> absolute install path` remap the manifest emitter uses to
/// rewrite `[license].files`. Empty `licenses.per_file` is a no-op
/// (returns an empty remap). `skeleton` is the FHS frame the
/// `filesystem` package owns, used identically to the emit-time
/// prune to decide which subpackages carry real content.
pub fn inject_license_install(
    merged_root: &Path,
    source_tree: &Path,
    pkg_name: &str,
    licenses: &LicenseReport,
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
    skeleton: &BTreeSet<String>,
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

    // Route to the anchor subpackage, deduping against entries that
    // already exist (the classify pass may have produced /usr or
    // /usr/share already from natural install output). Selecting the
    // anchor before the append means the license entries themselves
    // never tip the decision; selecting after the turd prune, with the
    // same skeleton set the emit-time prune uses, means a pure library's
    // skeleton-only `data` is judged empty and the license lands in
    // `[lib]` instead -- so the emit-time drop reaps `data` and no
    // hollow license-only package ships.
    let anchor =
        select_license_anchor(subpackages, skeleton).unwrap_or_else(|| "data".to_string());
    let bucket = subpackages.entry(anchor).or_default();
    let existing: BTreeSet<String> = bucket.iter().map(|e| e.path().to_string()).collect();
    for entry in new_entries {
        if !existing.contains(entry.path()) {
            bucket.push(entry);
        }
    }
    bucket.sort_by(|a, b| a.path().cmp(b.path()));

    Ok(remap)
}

/// Pick the subpackage the license should ship in. A subpackage carries
/// real content if it has any entry that is not an FHS-skeleton directory
/// -- the same test the emit-time prune applies, so "survives the prune"
/// and "is a valid anchor" agree. Precedence: `bin`, then `data`, `lib`,
/// `dev`, `doc`, `man`, `info`, `staticdev`, then any `lang/*`, then any
/// other surviving subpackage except the derived `debug`, and only `debug`
/// as a last resort. `None` only when nothing survives (a degenerate build
/// the earlier `check_install_nonempty` already rejects).
pub(crate) fn select_license_anchor(
    subpackages: &BTreeMap<String, Vec<FileEntry>>,
    skeleton: &BTreeSet<String>,
) -> Option<String> {
    let survives = |files: &[FileEntry]| {
        files
            .iter()
            .any(|fe| !matches!(fe, FileEntry::Directory(d) if skeleton.contains(&d.path)))
    };
    let surviving = |name: &str| subpackages.get(name).is_some_and(|f| survives(f));

    for c in ["bin", "data", "lib", "dev", "doc", "man", "info", "staticdev"] {
        if surviving(c) {
            return Some(c.to_string());
        }
    }
    if let Some((name, _)) =
        subpackages.iter().find(|(n, f)| n.starts_with("lang/") && survives(f))
    {
        return Some(name.clone());
    }
    if let Some((name, _)) =
        subpackages.iter().find(|(n, f)| n.as_str() != "debug" && survives(f))
    {
        return Some(name.clone());
    }
    subpackages.iter().find(|(_, f)| survives(f)).map(|(n, _)| n.clone())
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
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(remap.is_empty());
        assert!(subs.is_empty());
    }

    #[test]
    fn injects_copying_into_data_and_returns_remap() {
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
            &BTreeSet::new(),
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

        // data subpkg now has dir + regular entries.
        let data = subs.get("data").expect("data subpkg present");
        let paths: Vec<&str> = data.iter().map(|e| e.path()).collect();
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
        assert_eq!(sorted, expected, "data entries should be path-sorted");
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
            &BTreeSet::new(),
        )
        .unwrap();

        assert_eq!(remap.len(), 2);
        assert_eq!(
            remap.get(&PathBuf::from("gnulib/COPYING")).unwrap(),
            "/usr/share/pkg-licenses/patch/gnulib/COPYING"
        );
        // Subdir intermediate directory got an entry.
        let data = subs.get("data").unwrap();
        let paths: Vec<&str> = data.iter().map(|e| e.path()).collect();
        assert!(
            paths.contains(&"/usr/share/pkg-licenses/patch/gnulib"),
            "{paths:?}"
        );
        assert!(
            merged.join("usr/share/pkg-licenses/patch/gnulib/COPYING").is_file()
        );
    }

    #[test]
    fn does_not_duplicate_existing_data_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        let merged = tmp.path().join("merged");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&merged).unwrap();
        fs::write(source.join("COPYING"), "MIT text").unwrap();

        // Pre-populate data with /usr already owned (mirrors what
        // classify would do for a build that installed /usr/share/*).
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert(
            "data".into(),
            vec![FileEntry::Directory(DirectoryEntry {
                path: "/usr".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            })],
        );

        let report = make_report(&[("COPYING", "MIT")]);
        let _ = inject_license_install(&merged, &source, "hello", &report, &mut subs, &BTreeSet::new())
            .unwrap();

        let data = subs.get("data").unwrap();
        let usr_count = data.iter().filter(|e| e.path() == "/usr").count();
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
        let err = inject_license_install(&merged, &source, "hello", &report, &mut subs, &BTreeSet::new())
            .unwrap_err();
        match err {
            Error::Read { path, .. } => {
                assert!(path.ends_with("COPYING"), "{path:?}");
            }
            other => panic!("expected Error::Read, got {other:?}"),
        }
    }

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.to_string(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    /// Build a (subpackages, skeleton) fixture, copy a COPYING into the
    /// merged tree, run the inject, and return which subpackage(s) ended
    /// up owning the license file.
    fn route(
        subs: &mut BTreeMap<String, Vec<FileEntry>>,
        skeleton: &[&str],
    ) -> Vec<String> {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        let merged = tmp.path().join("merged");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&merged).unwrap();
        fs::write(source.join("COPYING"), "license text").unwrap();
        let skel: BTreeSet<String> = skeleton.iter().map(|s| s.to_string()).collect();
        let report = make_report(&[("COPYING", "MIT")]);
        inject_license_install(&merged, &source, "pkg", &report, subs, &skel).unwrap();
        let license = "/usr/share/pkg-licenses/pkg/COPYING";
        subs.iter()
            .filter(|(_, files)| files.iter().any(|e| e.path() == license))
            .map(|(name, _)| name.clone())
            .collect()
    }

    #[test]
    fn pure_library_routes_license_to_lib_not_data() {
        // data holds only skeleton dirs; lib holds the real object.
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("data".into(), vec![dir("/usr"), dir("/usr/lib64")]);
        subs.insert("lib".into(), vec![reg("/usr/lib64/libfoo.so.1")]);

        let owners = route(&mut subs, &["/usr", "/usr/lib64"]);
        assert_eq!(owners, vec!["lib".to_string()]);
        // data must not be resurrected: still only its skeleton dirs.
        let data: Vec<&str> = subs["data"].iter().map(|e| e.path()).collect();
        assert_eq!(data, vec!["/usr", "/usr/lib64"]);
    }

    #[test]
    fn non_empty_bin_keeps_the_license() {
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("bin".into(), vec![dir("/usr"), reg("/usr/bin/foo")]);
        subs.insert("lib".into(), vec![reg("/usr/lib64/libfoo.so.1")]);

        let owners = route(&mut subs, &["/usr", "/usr/lib64"]);
        assert_eq!(owners, vec!["bin".to_string()]);
    }

    #[test]
    fn pure_doc_package_falls_through_to_doc() {
        // No bin, no data, no lib/dev; everything is docdir files.
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("doc".into(), vec![reg("/usr/share/doc/foo/README")]);

        let owners = route(&mut subs, &["/usr", "/usr/share"]);
        assert_eq!(owners, vec!["doc".to_string()]);
    }

    #[test]
    fn skeleton_only_data_is_not_an_anchor() {
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("data".into(), vec![dir("/usr")]);
        subs.insert("doc".into(), vec![reg("/usr/share/doc/foo/README")]);
        let skel: BTreeSet<String> = ["/usr".to_string()].into_iter().collect();
        assert_eq!(select_license_anchor(&subs, &skel).as_deref(), Some("doc"));
    }

    #[test]
    fn debug_is_chosen_only_as_last_resort() {
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("debug".into(), vec![reg("/usr/lib/debug/foo.debug")]);
        subs.insert("lang/de".into(), vec![reg("/usr/share/locale/de/LC_MESSAGES/foo.mo")]);
        let skel = BTreeSet::new();
        // lang/* outranks debug.
        assert_eq!(select_license_anchor(&subs, &skel).as_deref(), Some("lang/de"));

        let mut only_debug: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        only_debug.insert("debug".into(), vec![reg("/usr/lib/debug/foo.debug")]);
        assert_eq!(
            select_license_anchor(&only_debug, &skel).as_deref(),
            Some("debug")
        );
    }

    #[test]
    fn custom_subpackage_outranks_debug() {
        // Next-to-last rung: no standard category and no lang/* survive,
        // but a custom subpackage and debug both do. The anchor must skip
        // debug in favour of the real custom content.
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("debug".into(), vec![reg("/usr/lib/debug/foo.debug")]);
        subs.insert("extras".into(), vec![reg("/opt/foo/extra")]);
        let skel = BTreeSet::new();
        assert_eq!(select_license_anchor(&subs, &skel).as_deref(), Some("extras"));
    }

    #[test]
    fn no_survivors_yields_none() {
        let mut subs: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subs.insert("data".into(), vec![dir("/usr")]);
        let skel: BTreeSet<String> = ["/usr".to_string()].into_iter().collect();
        assert_eq!(select_license_anchor(&subs, &skel), None);
    }
}
