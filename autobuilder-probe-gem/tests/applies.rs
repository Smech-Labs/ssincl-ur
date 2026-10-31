use std::fs;
use std::path::Path;

use autobuilder_core::Probe;
use autobuilder_probe_gem::probe;

fn touch(dir: &Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

/// A tree carrying every named top-level file.
fn tree(names: &[&str]) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    for n in names {
        touch(t.path(), n);
    }
    t
}

#[test]
fn name_is_gem() {
    assert_eq!(probe().name(), "gem");
}

/// The member sets rubygems.org gems actually carry, unpacked.
#[test]
fn applies_across_released_gem_shapes() {
    let shapes: &[&[&str]] = &[
        // rake, json, racc: the modern three-member gem.
        &["metadata.gz", "data.tar.gz", "checksums.yaml.gz"],
        // A gem built before checksums.yaml existed (rubygems < 2.0).
        &["metadata.gz", "data.tar.gz"],
        // A signed gem: one .sig beside each member.
        &[
            "metadata.gz",
            "metadata.gz.sig",
            "data.tar.gz",
            "data.tar.gz.sig",
            "checksums.yaml.gz",
            "checksums.yaml.gz.sig",
        ],
    ];
    for shape in shapes {
        let t = tree(shape);
        assert!(probe().applies(t.path()), "should apply to {shape:?}");
    }
}

/// Upstream checkouts and every other ecosystem's tree. A bare gemspec is
/// declined on purpose: `git ls-files` in it builds an empty gem.
#[test]
fn rejects_trees_without_both_members() {
    let shapes: &[&[&str]] = &[
        &[],
        &["metadata.gz"],
        &["data.tar.gz"],
        &["checksums.yaml.gz"],
        &["foo.gemspec", "Gemfile", "Rakefile"],
        &["foo.gemspec", "lib", "ext"],
        &["Makefile"],
        &["Makefile.PL"],
        &["configure", "Makefile.in"],
        &["CMakeLists.txt"],
        &["meson.build"],
        &["Cargo.toml"],
        &["go.mod"],
        &["setup.py"],
        &["pyproject.toml"],
        &["package.json"],
    ];
    for shape in shapes {
        let t = tree(shape);
        assert!(!probe().applies(t.path()), "should reject {shape:?}");
    }
}

#[test]
fn rejects_members_that_are_directories() {
    for dir in ["metadata.gz", "data.tar.gz"] {
        let t = tempfile::tempdir().unwrap();
        touch(t.path(), if dir == "metadata.gz" { "data.tar.gz" } else { "metadata.gz" });
        fs::create_dir(t.path().join(dir)).unwrap();
        assert!(!probe().applies(t.path()), "{dir} as a directory");
    }
}

/// The members have to be at the top of the tree: a vendored gem in a
/// subdirectory is somebody else's build.
#[test]
fn rejects_members_only_in_a_subdirectory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("vendor")).unwrap();
    touch(&t.path().join("vendor"), "metadata.gz");
    touch(&t.path().join("vendor"), "data.tar.gz");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_a_missing_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(&t.path().join("nonexistent")));
}
