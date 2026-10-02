use toml::{Table, Value};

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
    use super::cargo_package_manifest;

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
}
