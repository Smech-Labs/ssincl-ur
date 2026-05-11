//! Source-tree license discovery.
//!
//! Walks a tree, identifies plausible license-text candidates by filename,
//! reads each one, and matches it against the bundled template store.
//! Files that score above [`HIGH_CONFIDENCE`] populate `per_file`; files
//! between [`LOW_CONFIDENCE`] and [`HIGH_CONFIDENCE`] go on `low_confidence`;
//! anything below is treated as not-a-license-file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use askalono::TextData;
use walkdir::WalkDir;

use crate::aggregate::{aggregate_spdx, find_conflicts};
use crate::store::{Store, builtin_store};
use crate::{Error, LicenseReport, SpdxExpression};

/// Score at or above which a match goes into `per_file`.
pub const HIGH_CONFIDENCE: f32 = 0.9;

/// Score at or above which a match is flagged for human review, below which
/// the file is treated as unrelated to licensing.
pub const LOW_CONFIDENCE: f32 = 0.5;

/// Maximum size (bytes) we will read for a single license-candidate file.
/// Larger files are skipped -- license texts are well under this in practice.
pub const MAX_FILE_BYTES: u64 = 1 << 20; // 1 MiB

/// Detect licenses across `source_tree` using the bundled template store.
pub fn detect(source_tree: &Path) -> Result<LicenseReport, Error> {
    detect_with_store(source_tree, &builtin_store())
}

/// Detect licenses using a caller-supplied store. Exposed for tests and for
/// downstream tools that want to inject a custom corpus.
pub fn detect_with_store(source_tree: &Path, store: &Store) -> Result<LicenseReport, Error> {
    let mut per_file: BTreeMap<PathBuf, SpdxExpression> = BTreeMap::new();
    let mut low_confidence: Vec<PathBuf> = Vec::new();

    let walker = WalkDir::new(source_tree)
        .follow_links(false)
        .sort_by_file_name();

    for entry in walker {
        let entry = entry.map_err(|e| Error::Io {
            path: e.path().map(Path::to_path_buf).unwrap_or_default(),
            source: e.into(),
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        if !is_license_candidate(entry.path()) {
            continue;
        }
        let meta = entry.metadata().map_err(|e| Error::Io {
            path: entry.path().to_path_buf(),
            source: e.into(),
        })?;
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let text = match std::fs::read_to_string(entry.path()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(e) => {
                return Err(Error::Io {
                    path: entry.path().to_path_buf(),
                    source: e,
                });
            }
        };

        let m = store.inner().analyze(&TextData::from(text.as_str()));
        let rel = entry
            .path()
            .strip_prefix(source_tree)
            .unwrap_or(entry.path())
            .to_path_buf();

        if m.score >= HIGH_CONFIDENCE {
            let expr = SpdxExpression::parse(m.name)?;
            per_file.insert(rel, expr);
        } else if m.score >= LOW_CONFIDENCE {
            low_confidence.push(rel);
        }
    }

    low_confidence.sort();

    let aggregate = aggregate_spdx(per_file.values())?;
    let conflicts = find_conflicts(per_file.values());

    Ok(LicenseReport {
        aggregate,
        per_file: per_file.into_iter().collect(),
        conflicts,
        low_confidence,
    })
}

/// Filename extensions we reject outright: archives, executables, images,
/// and structured-data formats that occasionally use a `license` filename
/// stem but aren't license text.
const BINARY_EXTS: &[&str] = &[
    "gz", "bz2", "xz", "zst", "zip", "tar", "7z", "rar", "lz", "tgz", "tbz2", "txz", "exe", "dll",
    "so", "dylib", "bin", "o", "a", "png", "jpg", "jpeg", "gif", "ico", "pdf", "svg", "json",
    "yaml", "yml", "toml",
];

/// Conservative filename-based recognition of license-candidate files.
///
/// A path qualifies as a candidate if either:
///
/// - any path component (case-insensitively) is `licenses` -- the REUSE-style
///   `LICENSES/<spdx-id>.txt` layout -- and the file is not a known binary
///   extension; or
/// - the file's stem root (the prefix before the first `.` or `-`,
///   lowercased) is in the allowlist `license`, `licence`, `copying`,
///   `copyright`, `notice`, and no extension is in `BINARY_EXTS`.
fn is_license_candidate(path: &Path) -> bool {
    let name = match path.file_name().and_then(|s| s.to_str()) {
        Some(n) => n.to_lowercase(),
        None => return false,
    };

    if has_binary_extension(&name) {
        return false;
    }

    if path
        .components()
        .any(|c| c.as_os_str().eq_ignore_ascii_case("licenses"))
    {
        return true;
    }

    let stem_root = name
        .split(|c: char| c == '.' || c == '-')
        .next()
        .unwrap_or(&name);
    matches!(
        stem_root,
        "license" | "licence" | "copying" | "copyright" | "notice"
    )
}

fn has_binary_extension(lowercase_name: &str) -> bool {
    lowercase_name
        .split('.')
        .skip(1)
        .any(|part| BINARY_EXTS.contains(&part))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> &Path {
        Path::new(s)
    }

    #[test]
    fn candidates_root_names() {
        assert!(is_license_candidate(p("LICENSE")));
        assert!(is_license_candidate(p("LICENCE")));
        assert!(is_license_candidate(p("COPYING")));
        assert!(is_license_candidate(p("COPYRIGHT")));
        assert!(is_license_candidate(p("NOTICE")));
    }

    #[test]
    fn candidates_with_extensions() {
        assert!(is_license_candidate(p("LICENSE.txt")));
        assert!(is_license_candidate(p("LICENSE.md")));
        assert!(is_license_candidate(p("LICENSE.rst")));
        assert!(is_license_candidate(p("COPYING.txt")));
    }

    #[test]
    fn candidates_with_suffixes() {
        assert!(is_license_candidate(p("LICENSE-MIT")));
        assert!(is_license_candidate(p("LICENSE-APACHE")));
        assert!(is_license_candidate(p("COPYING.LIB")));
        assert!(is_license_candidate(p("COPYING.LESSER")));
        assert!(is_license_candidate(p("LICENSE-MIT.txt")));
    }

    #[test]
    fn candidates_in_licenses_directory() {
        assert!(is_license_candidate(p("LICENSES/MIT.txt")));
        assert!(is_license_candidate(p("licenses/Apache-2.0.txt")));
        assert!(is_license_candidate(p("project/LICENSES/GPL-3.0-only.txt")));
    }

    #[test]
    fn non_candidates_rejected() {
        assert!(!is_license_candidate(p("README.md")));
        assert!(!is_license_candidate(p("src/main.rs")));
        assert!(!is_license_candidate(p("Cargo.toml")));
        assert!(!is_license_candidate(p("LICENSE.tar.gz")));
        assert!(!is_license_candidate(p("license.json")));
    }
}
