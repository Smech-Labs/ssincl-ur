//! Post-build test-runner detection for the package check.
//!
//! The build probe picks a *default* check command (`make check`, `ctest`,
//! `meson test`, `cargo test`). But a project's real suite is sometimes a
//! runner the default never invokes -- most often GoogleTest binaries
//! sitting in the build tree that `make check` does not run. After the
//! build, [`resolve`] inspects the built tree and chooses the runner; a
//! recipe `[check].runner` force-pick overrides the auto-detection.
//!
//! The chosen runner fixes the parser (see [`crate::check_parse`]) and, for
//! `gtest`, the command (run the detected binaries instead of the build
//! system's check). A `[check].command` override still wins on the command.

use std::path::{Path, PathBuf};

use pkg_build::Command;

use crate::pipeline::BUILD_NS_ROOT;

/// Force-pick values accepted in `[check].runner`. Each names the parser to
/// dispatch; `gtest` additionally swaps the command to run the binaries.
pub const RUNNERS: &[&str] = &[
    "make", "autotools", "cmake", "ctest", "meson", "cargo", "autotest", "dejagnu", "gtest",
    "prove", "tap",
];

/// Whether `[check].runner = name` is a recognized runner.
pub fn is_runner(name: &str) -> bool {
    RUNNERS.contains(&name)
}

/// The parser key a build probe maps to with no detection or force-pick.
/// `make`/`autotools` share the autotools fallback chain.
pub fn probe_default_parser(probe_name: &str) -> &'static str {
    match probe_name {
        "cmake" => "cmake",
        "meson" => "meson",
        // rustcrate's `rustc --test` emits the same libtest output as
        // `cargo test` ("test result: ok. N passed; ..."), so it parses
        // with the cargo runner.
        "cargo" | "rustcrate" => "cargo",
        // autotools, make, and anything else route through the make chain.
        _ => "make",
    }
}

/// Resolve the runner for a finished build. Returns `(parser, command)`:
/// `parser` is the [`crate::check_parse::classify`] dispatch key; `command`
/// is `Some` only when the runner swaps the build-system check for its own
/// (gtest). Precedence: a `[check].command` override (already baked into
/// `default`) is respected -- this never overrides it; otherwise force-pick
/// `runner`, then auto-detected gtest, then the probe default.
pub fn resolve(
    force_runner: Option<&str>,
    command_overridden: bool,
    work_root: &Path,
    probe_name: &str,
) -> (String, Option<Command>) {
    let mut bins: Option<Vec<PathBuf>> = None;
    let runner = if let Some(r) = force_runner {
        r.to_string()
    } else if !command_overridden
        && !bins.get_or_insert_with(|| detect_gtest_binaries(work_root)).is_empty()
    {
        "gtest".to_string()
    } else {
        probe_default_parser(probe_name).to_string()
    };

    // The command is swapped only for gtest, and only when the recipe did
    // not pin an explicit `[check].command` (which a producer uses to build
    // then run the tests itself).
    let command = if runner == "gtest" && !command_overridden {
        gtest_command(work_root, bins.get_or_insert_with(|| detect_gtest_binaries(work_root)))
    } else {
        None
    };

    (runner, command)
}

/// Map a host path under `work_root` to its in-sandbox path (`work_root` is
/// pivoted to `/build`). Returns None if `p` is not under `work_root`.
fn to_sandbox_path(work_root: &Path, p: &Path) -> Option<PathBuf> {
    let rel = p.strip_prefix(work_root).ok()?;
    Some(Path::new(BUILD_NS_ROOT).join(rel))
}

/// Build the gtest command: run every detected gtest binary in turn (one per
/// line so a crashing binary does not stop the rest -- advisory), each at
/// its in-sandbox path. Their concatenated `[ PASSED ]/[ FAILED ]` summaries
/// are summed by `parse_gtest`. None when nothing was found.
fn gtest_command(work_root: &Path, bins: &[PathBuf]) -> Option<Command> {
    let mut script = String::new();
    for b in bins {
        if let Some(s) = to_sandbox_path(work_root, b) {
            script.push_str(&shell_single_quote(&s.to_string_lossy()));
            script.push('\n');
        }
    }
    if script.is_empty() {
        return None;
    }
    // Run from the source root; gtest binaries use absolute or no relative
    // data paths, and `/build` is always present.
    Some(
        Command::new("/bin/sh")
            .args(vec!["-c".to_string(), script])
            .cwd(BUILD_NS_ROOT),
    )
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Scan the built tree for GoogleTest binaries: executable ELF files whose
/// `DT_NEEDED` carries a `libgtest*` entry. Bounded to executable files so a
/// large build is not a whole-tree slurp. Deterministic (sorted) so the
/// rendered command is reproducible.
pub fn detect_gtest_binaries(work_root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    walk_executables(work_root, 0, &mut |path| {
        if let Some(deps) = crate::elf::read_elf_deps(path) {
            if deps.needed.iter().any(|n| n.starts_with("libgtest")) {
                found.push(path.to_path_buf());
            }
        }
    });
    found.sort();
    found
}

/// Recursively visit executable regular files under `dir`, depth-bounded.
fn walk_executables(dir: &Path, depth: usize, visit: &mut dyn FnMut(&Path)) {
    if depth > 12 {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_dir() {
            walk_executables(&path, depth + 1, visit);
        } else if ft.is_file() && is_executable(&path) {
            visit(&path);
        }
    }
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_defaults_route_to_parsers() {
        assert_eq!(probe_default_parser("autotools"), "make");
        assert_eq!(probe_default_parser("make"), "make");
        assert_eq!(probe_default_parser("cmake"), "cmake");
        assert_eq!(probe_default_parser("meson"), "meson");
        assert_eq!(probe_default_parser("cargo"), "cargo");
        assert_eq!(probe_default_parser("rustcrate"), "cargo");
    }

    #[test]
    fn is_runner_accepts_known_rejects_unknown() {
        assert!(is_runner("gtest"));
        assert!(is_runner("autotest"));
        assert!(!is_runner("pytest"));
        assert!(!is_runner(""));
    }

    #[test]
    fn force_pick_overrides_detection() {
        let td = tempfile::tempdir().unwrap();
        let (runner, command) = resolve(Some("dejagnu"), false, td.path(), "autotools");
        assert_eq!(runner, "dejagnu");
        // dejagnu runs via the build-system check -- no command swap.
        assert!(command.is_none());
    }

    #[test]
    fn no_force_no_gtest_falls_back_to_probe_default() {
        let td = tempfile::tempdir().unwrap();
        let (runner, command) = resolve(None, false, td.path(), "cmake");
        assert_eq!(runner, "cmake");
        assert!(command.is_none());
    }

    #[test]
    fn command_override_suppresses_gtest_swap() {
        // Even if force-picked gtest, an explicit command is respected.
        let td = tempfile::tempdir().unwrap();
        let (runner, command) = resolve(Some("gtest"), true, td.path(), "make");
        assert_eq!(runner, "gtest");
        assert!(command.is_none(), "explicit command must not be swapped");
    }

    fn write_mode(p: &Path, bytes: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn detects_executable_gtest_binaries_and_runs_them_at_sandbox_paths() {
        let td = tempfile::tempdir().unwrap();
        let elf = elf_read::fixtures::build_elf64(None, &["libgtest.so.1", "libc.so.6"]);
        let plain = elf_read::fixtures::build_elf64(None, &["libc.so.6"]);
        write_mode(&td.path().join("b/tests/unit_test"), &elf, 0o755);
        write_mode(&td.path().join("b/tests/it's here"), &elf, 0o755);
        write_mode(&td.path().join("b/tests/not_exec"), &elf, 0o644);
        write_mode(&td.path().join("b/app"), &plain, 0o755);
        let found = detect_gtest_binaries(td.path());
        assert_eq!(
            found,
            vec![td.path().join("b/tests/it's here"), td.path().join("b/tests/unit_test")]
        );
        let (runner, command) = resolve(None, false, td.path(), "cmake");
        assert_eq!(runner, "gtest");
        let command = command.expect("gtest swaps the command");
        assert_eq!(command, gtest_command(td.path(), &found).unwrap());
        let dbg = format!("{command:?}");
        assert!(dbg.contains("/build/b/tests/unit_test"), "{dbg}");
        assert!(dbg.contains(r"'/build/b/tests/it'\\''s here'"), "{dbg}");
        let (runner, command) = resolve(None, true, td.path(), "cmake");
        assert_eq!(runner, "cmake");
        assert!(command.is_none());
    }

    #[test]
    fn shell_single_quote_neutralises_metacharacters() {
        assert_eq!(shell_single_quote("a'b"), r"'a'\''b'");
        assert_eq!(shell_single_quote("a b $(x)\n"), "'a b $(x)\n'");
        assert_eq!(shell_single_quote(""), "''");
    }

    #[test]
    fn sandbox_path_maps_only_paths_under_the_work_root() {
        let root = Path::new("/w/root");
        assert_eq!(to_sandbox_path(root, Path::new("/w/root/a/b")), Some(PathBuf::from("/build/a/b")));
        assert_eq!(to_sandbox_path(root, Path::new("/elsewhere/a")), None);
        assert!(gtest_command(root, &[PathBuf::from("/elsewhere/a")]).is_none());
    }

    #[test]
    fn ignores_a_non_elf_executable() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("not_a_test.sh");
        std::fs::write(&p, "#!/bin/sh\necho hi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perm = std::fs::metadata(&p).unwrap().permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&p, perm).unwrap();
        }
        assert!(detect_gtest_binaries(td.path()).is_empty());
    }

    #[test]
    fn the_walk_reaches_depth_twelve_and_stops_there() {
        let td = tempfile::tempdir().unwrap();
        let elf = elf_read::fixtures::build_elf64(None, &["libgtest.so.1"]);
        let mut dir = td.path().to_path_buf();
        for i in 0..13 {
            dir.push(format!("d{i}"));
        }
        let deep = dir.join("too_deep");
        let ok = dir.parent().unwrap().join("deepest");
        write_mode(&deep, &elf, 0o755);
        write_mode(&ok, &elf, 0o755);
        assert_eq!(detect_gtest_binaries(td.path()), vec![ok]);
    }

    #[test]
    fn only_a_gtest_runner_swaps_the_command() {
        let td = tempfile::tempdir().unwrap();
        let elf = elf_read::fixtures::build_elf64(None, &["libgtest.so.1"]);
        write_mode(&td.path().join("t/unit"), &elf, 0o755);
        let (runner, command) = resolve(Some("make"), false, td.path(), "cmake");
        assert_eq!(runner, "make");
        assert!(command.is_none());
        let (runner, command) = resolve(Some("gtest"), false, td.path(), "make");
        assert_eq!(runner, "gtest");
        assert!(command.is_some());
    }
}
