use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use toml::{Table, Value};

/// Far beyond any real Cargo.toml or pyproject.toml.
pub const MANIFEST_MAX_BYTES: u64 = 1 << 20;

/// The text of `tree/name` when it is a regular file (a symlink to one counts)
/// of at most [`MANIFEST_MAX_BYTES`]. Probes read manifests on the host from an
/// unpacked upstream tree, so a link to a device or a FIFO must not be read.
pub fn read_manifest(tree: &Path, name: &str) -> Option<String> {
    let path = tree.join(name);
    if !fs::metadata(&path).ok()?.is_file() {
        return None;
    }
    let file = File::open(&path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(MANIFEST_MAX_BYTES + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= MANIFEST_MAX_BYTES).then_some(text)
}

/// [`cargo_package_manifest`] of the tree's Cargo.toml, read by
/// [`read_manifest`].
pub fn cargo_package_manifest_in(tree: &Path) -> Option<Table> {
    cargo_package_manifest(&read_manifest(tree, "Cargo.toml")?)
}

/// The parsed Cargo.toml when it has a `[package]` table; `None` for a
/// virtual workspace root or a manifest that does not parse. A leading BOM is
/// skipped. Shared by the cargo and rustcrate probes so they agree on which
/// trees are a crate.
pub fn cargo_package_manifest(text: &str) -> Option<Table> {
    let manifest: Table = text.strip_prefix('\u{feff}').unwrap_or(text).parse().ok()?;
    manifest
        .get("package")
        .is_some_and(Value::is_table)
        .then_some(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_package(text: &str) -> bool {
        cargo_package_manifest(text).is_some()
    }

    #[test]
    fn a_package_table_counts() {
        assert!(has_package("[package]\nname = \"a\"\nversion = \"1.0.0\"\n"));
    }

    #[test]
    fn the_table_is_returned_parsed() {
        let m = cargo_package_manifest("[package]\nname = \"a\"\n[[bin]]\nname = \"b\"\n").unwrap();
        assert!(m.contains_key("bin"));
    }

    #[test]
    fn spacing_inside_the_header_counts() {
        assert!(has_package("[ package ]\nname = \"a\"\n"));
        assert!(has_package("  [package]  # crate\nname = \"a\"\n"));
    }

    #[test]
    fn an_inline_or_dotted_package_table_counts() {
        assert!(has_package("package = { name = \"a\" }\n"));
        assert!(has_package("package.name = \"a\"\n"));
        assert!(has_package("[package.metadata.docs]\nall = true\n"));
    }

    #[test]
    fn a_leading_bom_is_skipped() {
        assert!(has_package("\u{feff}[package]\nname = \"a\"\n"));
        assert!(!has_package("\u{feff}[workspace]\nmembers = []\n"));
    }

    #[test]
    fn package_in_a_comment_or_string_does_not_count() {
        assert!(!has_package("# [package]\n[workspace]\nmembers = [\"a\"]\n"));
        assert!(!has_package("[workspace]\nnote = \"\"\"\n[package]\n\"\"\"\n"));
        assert!(!has_package("[workspace.metadata]\nx = '[package]'\n"));
    }

    #[test]
    fn a_virtual_workspace_root_does_not_count() {
        assert!(!has_package("[workspace]\nmembers = [\"a\", \"b\"]\n"));
        assert!(!has_package("[workspace.package]\nversion = \"1.0.0\"\n"));
    }

    #[test]
    fn a_non_table_package_key_does_not_count() {
        assert!(!has_package("package = \"a\"\n"));
    }

    #[test]
    fn an_unparsable_manifest_does_not_count() {
        assert!(!has_package("[package]\nname = \n"));
        assert!(!has_package("[package]\n[package]\n"));
        assert!(!has_package(""));
    }

    #[test]
    fn manifest_in_a_tree_is_read_and_parsed() {
        let t = tempfile::tempdir().unwrap();
        assert!(cargo_package_manifest_in(t.path()).is_none());
        fs::write(t.path().join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        assert!(cargo_package_manifest_in(t.path()).is_some());
        fs::write(t.path().join("Cargo.toml"), "[workspace]\n").unwrap();
        assert!(cargo_package_manifest_in(t.path()).is_none());
    }

    #[test]
    fn a_symlink_to_a_regular_manifest_is_read() {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("real.toml"), "[package]\nname = \"a\"\n").unwrap();
        std::os::unix::fs::symlink("real.toml", t.path().join("Cargo.toml")).unwrap();
        assert!(cargo_package_manifest_in(t.path()).is_some());
    }

    #[test]
    fn a_manifest_that_is_not_a_regular_file_is_refused_promptly() {
        let t = tempfile::tempdir().unwrap();
        let tree = t.path();
        std::os::unix::fs::symlink("/dev/zero", tree.join("zero")).unwrap();
        std::os::unix::fs::symlink("missing.toml", tree.join("dangling")).unwrap();
        fs::create_dir(tree.join("dir")).unwrap();
        let st = std::process::Command::new("mkfifo").arg(tree.join("fifo")).status().unwrap();
        assert!(st.success());
        std::os::unix::fs::symlink("fifo", tree.join("fifo-link")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = tree.to_path_buf();
        std::thread::spawn(move || {
            let names = ["zero", "dangling", "dir", "fifo", "fifo-link"];
            tx.send(names.map(|n| read_manifest(&dir, n).is_none())).unwrap();
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("read_manifest blocked");
        assert_eq!(got, [true; 5]);
    }

    #[test]
    fn an_over_cap_manifest_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let at_cap = "#".repeat(MANIFEST_MAX_BYTES as usize);
        fs::write(t.path().join("Cargo.toml"), &at_cap).unwrap();
        assert_eq!(read_manifest(t.path(), "Cargo.toml").map(|s| s.len()), Some(at_cap.len()));
        fs::write(t.path().join("Cargo.toml"), at_cap + "#").unwrap();
        assert!(read_manifest(t.path(), "Cargo.toml").is_none());
    }
}
