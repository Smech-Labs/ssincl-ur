//! End-to-end detect() tests against synthesized temp source trees.

use std::fs;
use std::path::Path;

use autobuilder_license::{Conflict, LicenseReport, detect};

fn read_template(id: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("licenses")
        .join(format!("{id}.txt"));
    fs::read_to_string(p).unwrap_or_else(|e| panic!("read {id}: {e}"))
}

fn write(tree: &Path, rel: &str, contents: &str) {
    let p = tree.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, contents).unwrap();
}

#[test]
fn detects_single_mit_license() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &read_template("MIT"));
    write(tmp.path(), "src/main.rs", "fn main() {}\n");

    let LicenseReport {
        aggregate,
        per_file,
        conflicts,
        low_confidence,
    } = detect(tmp.path()).unwrap();

    assert_eq!(aggregate.as_str(), "MIT");
    assert_eq!(per_file.len(), 1);
    let (path, expr) = per_file.iter().next().unwrap();
    assert_eq!(path.to_str().unwrap(), "LICENSE");
    assert_eq!(expr.as_str(), "MIT");
    assert!(conflicts.is_empty());
    assert!(low_confidence.is_empty());
}

#[test]
fn detects_dual_mit_and_apache_via_per_file_names() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-MIT", &read_template("MIT"));
    write(tmp.path(), "LICENSE-APACHE", &read_template("Apache-2.0"));

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "Apache-2.0 AND MIT");
    assert_eq!(report.per_file.len(), 2);
    assert!(report.conflicts.is_empty());
}

#[test]
fn detects_reuse_layout() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSES/MIT.txt", &read_template("MIT"));
    write(
        tmp.path(),
        "LICENSES/Apache-2.0.txt",
        &read_template("Apache-2.0"),
    );

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "Apache-2.0 AND MIT");
    assert_eq!(report.per_file.len(), 2);
}

#[test]
fn empty_tree_yields_noassertion() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "src/main.rs", "fn main() {}\n");

    let report = detect(tmp.path()).unwrap();
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.per_file.is_empty());
}

#[test]
fn surfaces_apache_gpl2_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-APACHE", &read_template("Apache-2.0"));
    write(tmp.path(), "LICENSE-GPL", &read_template("GPL-2.0-only"));

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "Apache-2.0 AND GPL-2.0-only");
    assert_eq!(report.conflicts.len(), 1);
    let Conflict { a, b, .. } = &report.conflicts[0];
    assert_eq!(a.as_str(), "Apache-2.0");
    assert_eq!(b.as_str(), "GPL-2.0-only");
}

#[test]
fn binary_extension_skipped_even_with_license_stem() {
    let tmp = tempfile::tempdir().unwrap();
    // A real license text but stashed under a binary-looking name -- the
    // candidate filter rejects it at the filename layer.
    write(tmp.path(), "LICENSE.tar.gz", &read_template("MIT"));
    let report = detect(tmp.path()).unwrap();
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.per_file.is_empty());
}

#[test]
fn deterministic_across_runs() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-MIT", &read_template("MIT"));
    write(tmp.path(), "LICENSE-APACHE", &read_template("Apache-2.0"));
    write(tmp.path(), "LICENSE-BSD", &read_template("BSD-3-Clause"));

    let a = detect(tmp.path()).unwrap();
    let b = detect(tmp.path()).unwrap();
    assert_eq!(a.aggregate.as_str(), b.aggregate.as_str());
    assert_eq!(a.aggregate.as_str(), "Apache-2.0 AND BSD-3-Clause AND MIT");
}
