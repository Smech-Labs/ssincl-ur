use std::fs;
use std::io::Write;
use std::path::Path;

use autobuilder_core::Probe;
use autobuilder_probe_gem::probe;

const SPEC: &[u8] = b"--- !ruby/object:Gem::Specification\nname: rake\n";

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn touch(dir: &Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

/// The tree unpack leaves for a released gem: its payload plus the spec.
fn gem_tree(payload: &[&str]) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("metadata.gz"), gzip(SPEC)).unwrap();
    for n in payload {
        touch(t.path(), n);
    }
    t
}

#[test]
fn name_is_gem() {
    assert_eq!(probe().name(), "gem");
}

/// Payload shapes real gems ship. The ones carrying another ecosystem's
/// marker are why gem ranks first.
#[test]
fn applies_across_released_gem_payloads() {
    let shapes: &[&[&str]] = &[
        // rake: pure ruby, an executable, nothing else at the top.
        &["MIT-LICENSE", "README.rdoc", "rake.gemspec"],
        // asciidoctor: dotfile, translations, a man page dir.
        &[".yardopts", "LICENSE", "README.adoc", "asciidoctor.gemspec"],
        // json: a C extension under ext/.
        &["BSDL", "COPYING", "LEGAL", "json.gemspec"],
        // A gem that ships its own Rakefile-driving Makefile.
        &["Makefile", "Rakefile", "LICENSE"],
        // A Rust extension built through rb_sys.
        &["Cargo.toml", "Cargo.lock", "LICENSE"],
        // A vendored C library at the top.
        &["configure", "Makefile.in", "LICENSE"],
        // A payload that is nothing but the spec's companions.
        &[],
    ];
    for shape in shapes {
        let t = gem_tree(shape);
        assert!(probe().applies(t.path()), "should apply to {shape:?}");
    }
}

#[test]
fn rejects_trees_without_a_gem_spec() {
    let shapes: &[&[&str]] = &[
        &[],
        &["foo.gemspec", "Gemfile", "Rakefile"],
        &["foo.gemspec", "lib", "ext"],
        &["data.tar.gz", "checksums.yaml.gz"],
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
        let t = tempfile::tempdir().unwrap();
        for n in *shape {
            touch(t.path(), n);
        }
        assert!(!probe().applies(t.path()), "should reject {shape:?}");
    }
}

/// A metadata.gz that is not a gem's spec is somebody's data file.
#[test]
fn rejects_a_metadata_gz_that_is_not_a_gem_spec() {
    let bodies: &[Vec<u8>] = &[
        Vec::new(),
        b"--- !ruby/object:Gem::Specification".to_vec(),
        gzip(b"{\"name\": \"not a gem\"}"),
        gzip(b"--- !ruby/object:Gem::Spec"),
        gzip(b""),
    ];
    for body in bodies {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("metadata.gz"), body).unwrap();
        assert!(!probe().applies(t.path()), "should reject {body:?}");
    }
}

#[test]
fn rejects_metadata_gz_as_a_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("metadata.gz")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[cfg(unix)]
#[test]
fn rejects_an_unreadable_metadata_gz() {
    use std::os::unix::fs::PermissionsExt;
    let t = gem_tree(&[]);
    let spec = t.path().join("metadata.gz");
    fs::set_permissions(&spec, fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads through mode 000, so only assert when the open really fails.
    if fs::File::open(&spec).is_err() {
        assert!(!probe().applies(t.path()));
    }
}

/// The spec has to be at the top of the tree: a vendored gem in a
/// subdirectory is somebody else's build.
#[test]
fn rejects_a_spec_only_in_a_subdirectory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("vendor")).unwrap();
    fs::write(t.path().join("vendor").join("metadata.gz"), gzip(SPEC)).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_a_missing_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(&t.path().join("nonexistent")));
}

/// Only the spec's head is read: a body that breaks before the head is out
/// is rejected, one that breaks after it is not this probe's concern.
#[test]
fn reads_only_as_far_as_the_spec_head() {
    let whole = gzip(SPEC);
    let header_only = whole[..10].to_vec();
    let mut reserved_block = whole[..10].to_vec();
    reserved_block.push(0x07);
    let mut half = whole.clone();
    half.truncate(whole.len() / 2);
    let mut corrupt = whole.clone();
    for b in &mut corrupt[10..] {
        *b ^= 0xff;
    }
    for body in [&header_only, &reserved_block, &half, &corrupt] {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("metadata.gz"), body).unwrap();
        assert!(!probe().applies(t.path()), "should reject {body:?}");
    }

    // A stored deflate block holding the whole head, then nothing: no trailer, no crc.
    let mut no_trailer = whole[..10].to_vec();
    let len = SPEC.len() as u16;
    no_trailer.push(0x01);
    no_trailer.extend_from_slice(&len.to_le_bytes());
    no_trailer.extend_from_slice(&(!len).to_le_bytes());
    no_trailer.extend_from_slice(SPEC);
    let mut bad_crc = gzip(SPEC);
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 0xff;
    for body in [&no_trailer, &bad_crc] {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("metadata.gz"), body).unwrap();
        assert!(probe().applies(t.path()), "should apply to {body:?}");
    }
}
