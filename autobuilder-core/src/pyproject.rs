use std::fs;
use std::path::Path;

use toml::{Table, Value};

/// Does the tree's pyproject.toml declare a `[build-system]` table? Without
/// one PEP 517 falls back to the legacy setup.py path, so the pep517 probe
/// declines and the setuptools probe takes a tree with a setup.py. A leading
/// BOM is skipped; a missing or unparsable pyproject.toml declares nothing.
pub fn pyproject_has_build_system(source_tree: &Path) -> bool {
    let Ok(text) = fs::read_to_string(source_tree.join("pyproject.toml")) else {
        return false;
    };
    text.strip_prefix('\u{feff}')
        .unwrap_or(&text)
        .parse::<Table>()
        .is_ok_and(|t| t.get("build-system").is_some_and(Value::is_table))
}

#[cfg(test)]
mod tests {
    use super::pyproject_has_build_system;

    fn has(text: &str) -> bool {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("pyproject.toml"), text).unwrap();
        pyproject_has_build_system(t.path())
    }

    #[test]
    fn a_build_system_table_counts() {
        assert!(has("[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"setuptools.build_meta\"\n"));
        assert!(has("[ build-system ]\nrequires = []\n"));
        assert!(has("build-system = { requires = [\"hatchling\"] }\n"));
        assert!(has("\u{feff}[build-system]\nrequires = []\n"));
    }

    #[test]
    fn tool_config_only_does_not_count() {
        assert!(!has("[tool.black]\nline-length = 88\n"));
        assert!(!has("[project]\nname = \"x\"\n"));
        assert!(!has("# [build-system]\n[tool.ruff]\nnote = \"[build-system]\"\n"));
        assert!(!has(""));
    }

    #[test]
    fn a_non_table_or_unparsable_build_system_does_not_count() {
        assert!(!has("build-system = \"setuptools\"\n"));
        assert!(!has("[build-system]\nrequires = [\n"));
    }

    #[test]
    fn a_missing_or_directory_pyproject_does_not_count() {
        let t = tempfile::tempdir().unwrap();
        assert!(!pyproject_has_build_system(t.path()));
        std::fs::create_dir(t.path().join("pyproject.toml")).unwrap();
        assert!(!pyproject_has_build_system(t.path()));
    }
}
