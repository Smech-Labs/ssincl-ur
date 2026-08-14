use std::fs;
use std::path::Path;

use autobuilder_core::Probe;
use autobuilder_probe_perl::probe;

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
fn name_is_perl() {
    assert_eq!(probe().name(), "perl");
}

#[test]
fn applies_to_a_bare_makefile_pl() {
    let t = tree(&["Makefile.PL"]);
    assert!(probe().applies(t.path()));
}

/// The shapes real CPAN distributions ship. Every one of these is a tree
/// the probe must claim; the extra files are the ones that vary from dist
/// to dist and must not change the answer.
#[test]
fn applies_across_real_distribution_shapes() {
    let shapes: &[&[&str]] = &[
        // Class-Inspector: pure perl, the minimal modern dist.
        &["Makefile.PL", "META.json", "META.yml", "MANIFEST", "Changes"],
        // XML-Parser: XS, with a bundled Expat subdir and a typemap.
        &["Makefile.PL", "Parser.xs", "typemap", "MANIFEST"],
        // File-ShareDir: ships a share/ tree its Makefile.PL installs.
        &["Makefile.PL", "META.json", "MANIFEST"],
        // Parse-Yapp: installs a script into /usr/bin as well as modules.
        &["Makefile.PL", "MANIFEST", "Changes", "README"],
        // File-ShareDir-Install: a build-time-only helper.
        &["Makefile.PL", "META.json", "Changes"],
        // An older dist with none of the META files.
        &["Makefile.PL", "MANIFEST"],
        // A dist shipping both generators: MakeMaker still works, and
        // Module::Build's own passthrough Makefile.PL is the file here.
        &["Makefile.PL", "Build.PL", "META.json"],
        // A dist with a SIGNATURE and an author-side .PL alongside.
        &["Makefile.PL", "SIGNATURE", "MANIFEST.SKIP"],
        // Nothing but the marker and a test dir's leftovers.
        &["Makefile.PL", "Changes"],
        // A dist that also ships a README.pod.
        &["Makefile.PL", "README.pod", "META.yml"],
    ];
    for shape in shapes {
        let t = tree(shape);
        assert!(probe().applies(t.path()), "should apply to {shape:?}");
    }
}

/// Trees that must NOT match. The C build systems are ranked above perl
/// so precedence would resolve those anyway, but a probe that claims a
/// tree it cannot build is a lie regardless of who wins.
#[test]
fn rejects_trees_without_the_marker() {
    let shapes: &[&[&str]] = &[
        &[],
        &["Makefile"],
        &["configure", "Makefile.in"],
        &["configure.ac", "Makefile.am"],
        &["CMakeLists.txt"],
        &["meson.build", "meson_options.txt"],
        &["Cargo.toml", "Cargo.lock"],
        &["go.mod", "go.sum"],
        &["setup.py"],
        &["pyproject.toml"],
        &["package.json"],
        &["pom.xml"],
        // Module::Build only: a different generator with a different
        // phase set, and no Makefile.PL to run.
        &["Build.PL", "META.json"],
    ];
    for shape in shapes {
        let t = tree(shape);
        assert!(!probe().applies(t.path()), "should reject {shape:?}");
    }
}

#[test]
fn rejects_makefile_pl_as_a_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("Makefile.PL")).unwrap();
    assert!(!probe().applies(t.path()));
}

/// The marker has to be at the top of the tree. A bindings subdirectory
/// is somebody else's build.
#[test]
fn rejects_makefile_pl_only_in_a_subdirectory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("perl")).unwrap();
    touch(&t.path().join("perl"), "Makefile.PL");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_a_missing_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(&t.path().join("nonexistent")));
}
