//! Exit-code + behaviour contract for `designer fmt` / `designer lint`.

use std::fs;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_designer");

const NONCANONICAL: &str = "[recipe]\ndescription = \"d\"\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[build_deps]\nneeded = [\"a\", \"b\"]\n";

/// A `designer` that cannot find a build floor: an empty deploy root and
/// no designer-token, so no test reaches the host's live services.
fn designer() -> Command {
    let nowhere = std::env::temp_dir().join("designer-cli-fmt-no-root");
    let mut c = Command::new(BIN);
    c.env("XDG_CONFIG_HOME", &nowhere).arg("--root").arg(&nowhere);
    c
}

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
    let out = designer().arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("would reformat"), "{stdout}");
}

#[test]
fn fmt_writes_then_lint_is_clean() {
    let t = tempfile::tempdir().unwrap();
    let p = write_recipe(&t.path().join("pkg"), NONCANONICAL);

    let out = designer().arg("fmt").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let formatted = fs::read_to_string(&p).unwrap();
    assert_ne!(formatted, NONCANONICAL);
    // name pinned first, deps expanded.
    assert!(formatted.starts_with("[recipe]\nname = \"n\""), "{formatted}");
    assert!(formatted.contains("needed = [\n    \"a\",\n    \"b\",\n]"), "{formatted}");

    let out = designer().arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn already_canonical_lints_clean() {
    let t = tempfile::tempdir().unwrap();
    let p = write_recipe(&t.path().join("pkg"), NONCANONICAL);
    // canonicalize via fmt, then lint must be a no-op.
    designer().arg("fmt").arg(&p).output().unwrap();
    let out = designer().arg("lint").arg(&p).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn empty_dir_exits_2_with_hint() {
    let t = tempfile::tempdir().unwrap();
    let out = designer().arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no recipe.toml found"), "{stderr}");
}

#[test]
fn missing_path_exits_failure() {
    let out = designer().arg("fmt").arg("/nonexistent/xyz").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn no_path_argument_exits_2() {
    let out = designer().arg("fmt").output().unwrap();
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
    let out = designer().arg("lint").arg(t.path()).output().unwrap();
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
    let out = designer().arg("fmt").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn a_deprecated_license_id_is_a_gating_lint_error() {
    let t = tempfile::tempdir().unwrap();
    let body = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"GPL-3.0\"\n\n[[source]]\npath = \"source\"\n";
    write_recipe(&t.path().join("pkg"), body);
    let out = designer().arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("error") && stdout.contains("license-invalid-spdx"), "{stdout}");
}

#[test]
fn lint_warning_does_not_gate() {
    // Canonical recipe whose version is absent from the source url --
    // a `version-drift` WARNING. Warnings advise; exit stays 0.
    let t = tempfile::tempdir().unwrap();
    let body = "[recipe]\nname = \"n\"\nversion = \"9.9.9\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/n-1.0.0.tar.gz\"\nsha256 = \"abc\"\n";
    write_recipe(&t.path().join("pkg"), body);
    let out = designer().arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("version-drift"), "{stdout}");
}

#[test]
fn lint_says_once_when_the_build_floor_is_unreachable() {
    let t = tempfile::tempdir().unwrap();
    write_recipe(&t.path().join("a"), "[recipe]\nname = \"a\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n");
    write_recipe(&t.path().join("b"), "[recipe]\nname = \"b\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n");
    let out = designer().arg("lint").arg(t.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches("build floor not checked").count(), 1, "{stderr}");
    assert!(stderr.contains("via designer-api"), "{stderr}");
}

#[test]
fn lint_flags_a_restated_floor_tool_from_the_dispatcher() {
    use std::io::{Read, Write};
    let root = tempfile::tempdir().unwrap();
    let out = Command::new(BIN).arg("--root").arg(root.path()).arg("init").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let keys = root.path().join("var/lib/dispatcher/keys");
    fs::create_dir_all(&keys).unwrap();
    fs::write(keys.join("designer.token"), "tok\n").unwrap();
    let run = root.path().join("run/dispatcher");
    fs::create_dir_all(&run).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(run.join("api.sock")).unwrap();
    let body = r#"{"buildroot_repo":"Buildroot-6.4","wholesale":false,"base":[{"entry":"autoconf","package":"autoconf","subpkgs":["bin","data","lib","main"]},{"entry":"zlib","package":"zlib","subpkgs":["bin","data","lib","main"]}],"chain_subpkgs":{"autoconf":["bin","data"],"zlib":["dev","lib"]},"probe_tools":{},"host_subpkgs":["bin","data","lib","main"]}"#;
    // The default registry's primary repo is the floor lint asks about.
    let layout = r#"{"registries":[{"name":"dev","local_path":"/r/dev"}],"repos":[{"name":"Dev","root":"/r/Dev","realizes":"dev","primary":true}]}"#;
    let server = std::thread::spawn(move || {
        let mut floor_req = String::new();
        for _ in 0..2 {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let answer = if req.starts_with("GET /api/v1/layout ") { layout } else { body };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
            conn.write_all(resp.as_bytes()).unwrap();
            if !req.starts_with("GET /api/v1/layout ") {
                floor_req = req;
            }
        }
        floor_req
    });

    let t = tempfile::tempdir().unwrap();
    let recipe = "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[build_deps]\nneeded = [\n    \"autoconf\",\n    \"zlib\",\n]\n";
    write_recipe(&t.path().join("n"), recipe);
    let out = Command::new(BIN)
        .env("XDG_CONFIG_HOME", root.path())
        .arg("--root")
        .arg(root.path())
        .arg("lint")
        .arg(t.path())
        .output()
        .unwrap();
    let req = server.join().unwrap();
    assert!(req.starts_with("GET /api/v1/buildroot/floor?repo=Dev "), "{req}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("deps-restates-floor") && stdout.contains("`autoconf`"), "{stdout}");
    assert!(!stdout.contains("`zlib`"), "{stdout}");
    assert!(!stderr.contains("build floor not checked"), "{stderr}");
}
