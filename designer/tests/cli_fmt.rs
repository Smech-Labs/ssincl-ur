//! Exit-code + behaviour contract for `designer fmt` / `designer lint`.

use std::fs;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_designer");

const NONCANONICAL: &str = "[recipe]\ndescription = \"d\"\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[build_deps]\nneeded = [\"a\", \"b\"]\n";

fn write_recipe(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    fs::create_dir_all(dir).unwrap();
    let p = dir.join("recipe.toml");
    fs::write(&p, body).unwrap();
    p
}

#[test]
fn lint_reports_drift_with_exit_1() {
    let t = tempfile::tempdir().unwrap();
    write_recipe(&t.path().join("pkg"), NONCANONICAL);
    let out = Command::new(BIN).arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("would reformat"), "{stdout}");
}

#[test]
fn fmt_writes_then_lint_is_clean() {
    let t = tempfile::tempdir().unwrap();
    let p = write_recipe(&t.path().join("pkg"), NONCANONICAL);

    let out = Command::new(BIN).arg("fmt").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let formatted = fs::read_to_string(&p).unwrap();
    assert_ne!(formatted, NONCANONICAL);
    // name pinned first, deps expanded.
    assert!(formatted.starts_with("[recipe]\nname = \"n\""), "{formatted}");
    assert!(formatted.contains("needed = [\n    \"a\",\n    \"b\",\n]"), "{formatted}");

    let out = Command::new(BIN).arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn already_canonical_lints_clean() {
    let t = tempfile::tempdir().unwrap();
    let p = write_recipe(&t.path().join("pkg"), NONCANONICAL);
    // canonicalize via fmt, then lint must be a no-op.
    Command::new(BIN).arg("fmt").arg(&p).output().unwrap();
    let out = Command::new(BIN).arg("lint").arg(&p).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn empty_dir_exits_2_with_hint() {
    let t = tempfile::tempdir().unwrap();
    let out = Command::new(BIN).arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no recipe.toml found"), "{stderr}");
}

#[test]
fn missing_path_exits_failure() {
    let out = Command::new(BIN).arg("fmt").arg("/nonexistent/xyz").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn no_path_argument_exits_2() {
    let out = Command::new(BIN).arg("fmt").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

// Already-canonical recipe (no format drift) that names a patch blob
// which is absent -- a semantic lint ERROR gates even though fmt is a
// no-op.
const CANON_MISSING_PATCH: &str = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[source]]\npath = \"source\"\n\n[[patch]]\nfile = \"0001-x.patch\"\nstrip = 1\nstage = \"build\"\n";

#[test]
fn lint_error_gates_even_when_format_clean() {
    let t = tempfile::tempdir().unwrap();
    write_recipe(&t.path().join("pkg"), CANON_MISSING_PATCH);
    let out = Command::new(BIN).arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("patch-missing"), "{stdout}");
    // It is the lint error, not format drift, that gated.
    assert!(!stdout.contains("would reformat"), "{stdout}");
}

#[test]
fn fmt_mode_also_gates_on_lint_error() {
    let t = tempfile::tempdir().unwrap();
    write_recipe(&t.path().join("pkg"), CANON_MISSING_PATCH);
    let out = Command::new(BIN).arg("fmt").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn lint_warning_does_not_gate() {
    // Canonical recipe whose version is absent from the source url --
    // a `version-drift` WARNING. Warnings advise; exit stays 0.
    let t = tempfile::tempdir().unwrap();
    let body = "[recipe]\nname = \"n\"\nversion = \"9.9.9\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/n-1.0.0.tar.gz\"\nsha256 = \"abc\"\n";
    write_recipe(&t.path().join("pkg"), body);
    let out = Command::new(BIN).arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("version-drift"), "{stdout}");
}
