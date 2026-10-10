use std::path::Path;

use toml::{Table, Value};

/// Does the tree's pyproject.toml declare a `[build-system]` table? Without
/// one the pep517 probe declines unless a setup.py gives PEP 517 its legacy
/// setuptools fallback. A leading BOM is skipped; a missing or unparsable
/// pyproject.toml declares nothing, as does one that is not a bounded
/// regular file (see [`crate::read_manifest`]).
pub fn pyproject_has_build_system(source_tree: &Path) -> bool {
    let Some(text) = crate::read_manifest(source_tree, "pyproject.toml") else {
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

    #[test]
    fn a_device_or_fifo_pyproject_does_not_count_and_does_not_block() {
        let t = tempfile::tempdir().unwrap();
        let zero = t.path().join("zero");
        let fifo = t.path().join("fifo");
        std::fs::create_dir_all(&zero).unwrap();
        std::fs::create_dir_all(&fifo).unwrap();
        std::os::unix::fs::symlink("/dev/zero", zero.join("pyproject.toml")).unwrap();
        let st = std::process::Command::new("mkfifo").arg(fifo.join("pyproject.toml")).status().unwrap();
        assert!(st.success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tx.send([pyproject_has_build_system(&zero), pyproject_has_build_system(&fifo)]).unwrap();
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("pyproject read blocked");
        assert_eq!(got, [false, false]);
    }
}
