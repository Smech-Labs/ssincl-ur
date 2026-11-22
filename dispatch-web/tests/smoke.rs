//! Surface smoke for dispatch-web: the binary builds, `version`
//! prints, `check-config` accepts / rejects what it should, and a
//! freshly-bound server serves the index.html stub at `/`.
//!
//! Full proxy behaviour against a stub dispatcher lands in the
//! implementing phase.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_smech-dispatch-web"))
}

#[test]
fn version_prints_name_and_version() {
    let out = Command::new(bin())
        .arg("version")
        .output()
        .expect("run dispatch-web version");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("dispatch-web "), "stdout = {s:?}");
}

#[test]
fn no_subcommand_prints_usage_exit_2() {
    let out = Command::new(bin())
        .output()
        .expect("run dispatch-web with no args");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("usage"), "stderr = {s:?}");
}

#[test]
fn unknown_subcommand_prints_usage_exit_2() {
    let out = Command::new(bin())
        .arg("frobnicate")
        .output()
        .expect("run dispatch-web frobnicate");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("unknown subcommand"), "stderr = {s:?}");
}

#[test]
fn check_config_accepts_minimal_toml() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), "").unwrap();
    let out = Command::new(bin())
        .arg("check-config")
        .arg(tmp.path())
        .output()
        .expect("run dispatch-web check-config");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
}

#[test]
fn check_config_rejects_empty_socket_path() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), "socket_path = \"\"\n").unwrap();
    let out = Command::new(bin())
        .arg("check-config")
        .arg(tmp.path())
        .output()
        .expect("run dispatch-web check-config");
    assert!(!out.status.success());
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("socket_path"), "stderr = {s:?}");
}

#[test]
fn check_config_rejects_missing_file() {
    let out = Command::new(bin())
        .arg("check-config")
        .arg("/nonexistent/dispatch-web.toml")
        .output()
        .expect("run dispatch-web check-config");
    assert!(!out.status.success());
}

#[test]
fn serve_returns_index_html_at_root_with_bundle_and_style_links() {
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let body = match wait_for_get(&listen, "/", Duration::from_secs(5)) {
        Ok(b) => b,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("GET /: {e}");
        }
    };
    let _ = child.kill();
    let _ = child.wait();

    // Shell links the SPA + stylesheet by path; the actual SPA is
    // served as a separate request.
    assert!(body.contains("dispatch-web"), "body = {body:?}");
    assert!(body.contains("/bundle.js"), "body = {body:?}");
    assert!(body.contains("/style.css"), "body = {body:?}");
}

#[test]
fn serve_returns_bundle_js() {
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_get_full(&listen, "/bundle.js", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let (head, body) = result.expect("GET /bundle.js");
    assert!(
        head.to_ascii_lowercase().contains("content-type: application/javascript"),
        "headers = {head}"
    );
    assert!(body.contains("dispatch-web SPA"), "bundle body marker missing");
    for marker in [
        "viewActivity",
        "viewBuildsList",
        "viewBuildDetail",
        "viewJobDetail",
        "viewRegistries",
        "viewRecipesList",
        "viewRecipeDetail",
        "viewAudit",
        "viewCatalog",
        "viewDesigner",
        "viewPackages",
        "viewPackageDetail",
        "viewTrust",
        "viewRepos",
        "viewRepoDetail",
        "viewRuns",
        "viewStages",
        "viewSearch",
        "viewTests",
        "viewCompositions",
        "viewCompositionDetail",
        "viewImages",
        "viewImageDetail",
    ] {
        assert!(body.contains(marker), "bundle missing view '{marker}'");
    }
    // The refusal explainer is not a view but is the only thing standing
    // between an operator and a raw designer-api error paragraph.
    for marker in [
        "explainActionError",
        "explainSonameAbi",
        "errExplain",
        // The review run: deciding on a target detail page continues to
        // the next proposal waiting in the closure.
        "advanceReviewRun",
        "nextReviewTarget",
    ] {
        assert!(body.contains(marker), "bundle missing helper '{marker}'");
    }
}

/// S2 of the 2026-10-07 dispatch-web review: no response carried a CSP or
/// frame protection, so one slip in the SPA was a token theft.
#[test]
fn every_response_carries_the_security_headers() {
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let mut results = Vec::new();
    for path in ["/", "/bundle.js", "/local/designer"] {
        results.push((path, wait_for_get_full(&listen, path, Duration::from_secs(5))));
    }
    let _ = child.kill();
    let _ = child.wait();
    for (path, r) in results {
        let (head, _) = r.unwrap_or_else(|e| panic!("GET {path}: {e}"));
        let head = head.to_ascii_lowercase();
        assert!(head.contains("script-src 'self'"), "{path}: {head}");
        assert!(head.contains("frame-ancestors 'none'"), "{path}: {head}");
        assert!(head.contains("x-frame-options: deny"), "{path}: {head}");
        assert!(head.contains("x-content-type-options: nosniff"), "{path}: {head}");
    }
}

#[test]
fn serve_returns_style_css() {
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_get_full(&listen, "/style.css", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let (head, _body) = result.expect("GET /style.css");
    assert!(
        head.to_ascii_lowercase().contains("content-type: text/css"),
        "headers = {head}"
    );
}

#[test]
fn serve_data_dir_form_starts_and_serves_index() {
    // Trivial-startup mode: positional <data-dir> derives socket
    // path. No keys here -> token-less start (one stderr warning),
    // server still up.
    let tmp = make_tree();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_get(&listen, "/", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let body = result.expect("GET /");
    assert!(body.contains("dispatch-web"), "body = {body:?}");
}

#[test]
fn serve_rejects_a_tree_with_no_state_dir() {
    let out = Command::new(bin())
        .args(["serve", "--root", "/nonexistent/dispatch-data-dir"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("not a directory"), "stderr = {s:?}");
}

#[test]
fn serve_accepts_root_equals_value() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.arg("serve")
        .arg(format!("--root={}", tmp.path().display()))
        .args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let result = wait_for_status(&listen, "/", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("GET /"), 200);
}

#[test]
fn serve_refuses_a_trailing_bare_root() {
    let out = Command::new(bin())
        .args(["serve", "--listen", "127.0.0.1:0", "--root"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("--root requires a value"), "stderr = {s:?}");
}

#[test]
fn serve_refuses_a_bare_positional() {
    // There is no <data-dir> positional any more.
    let out = Command::new(bin())
        .args(["serve", "/some/path"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("unexpected argument"), "stderr = {s:?}");
}

#[test]
fn serve_data_dir_local_catalog_404_when_absent() {
    // Data dir with no catalog/ subdirectory -> /local/catalog
    // declines cleanly with 404.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/local/catalog", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/catalog"), 404);
}

#[test]
fn serve_data_dir_local_designer_404_when_absent() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/local/designer", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/designer"), 404);
}

#[test]
fn serve_data_dir_local_paths_reports_the_re_rooted_dirs() {
    // /local/paths is convention, not inventory: the tree here holds no
    // repos/ or recipes/ dir at all and the endpoint still answers, because
    // a create form needs to know where a repo BELONGS. `--root` re-roots
    // every constant, so the answer proves the layout is being read rather
    // than a literal echoed back.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_get(&listen, "/local/paths", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let body = result.expect("/local/paths");
    let root = tmp.path().display().to_string();
    assert!(
        body.contains(&format!("{root}/var/lib/dispatcher/repos")),
        "repos dir missing from {body}"
    );
    assert!(
        body.contains(&format!("{root}/var/lib/dispatcher/recipes")),
        "recipes dir missing from {body}"
    );
    assert!(
        body.contains(&format!("{root}/var/lib/dispatcher/catalog/trust")),
        "trust dir missing from {body}"
    );
}

#[test]
fn serve_data_dir_local_search_404_when_index_absent() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    // No <data-dir>/state/search.sqlite -> the endpoint is not configured.
    let result = wait_for_status(&listen, "/local/search?q=zlib", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/search"), 404);
}

#[test]
fn serve_data_dir_local_designer_target_route_is_registered_and_404s_when_absent() {
    // Pairs with the empty-tmp test above to confirm the per-target
    // route is wired into the same Router branch and returns 404
    // (not 405 / 404 fallback / 502 proxy hit) when no designer
    // journal exists. Asserts the route exists structurally; the
    // unit tests in designer.rs cover the projection itself.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(
        &listen,
        "/local/designer/targets/01J-PLACEHOLDER",
        Duration::from_secs(5),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        result.expect("/local/designer/targets/{id}"),
        404,
        "unconfigured-data-dir path must short-circuit to 404"
    );
}

#[test]
fn serve_data_dir_local_designer_run_index_route_is_registered_and_404s_when_absent() {
    // The builds list joins /local/designer/run-index onto the runs
    // list to name the closure behind a closure build. Confirm the
    // route is wired and short-circuits to 404 (not 405 / proxy hit)
    // when no designer journal exists; the projection is covered by
    // the designer.rs unit tests.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(
        &listen,
        "/local/designer/run-index",
        Duration::from_secs(5),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        result.expect("/local/designer/run-index"),
        404,
        "unconfigured-data-dir path must short-circuit to 404"
    );
}

#[test]
fn serve_data_dir_local_soname_providers_rejects_a_traversing_closure_name() {
    // The closure name is joined onto the closures root to find the
    // store, so the guard is the whole security story for this route.
    // A missing name is 400 too -- the map is only meaningful per
    // closure -- and both must land before any filesystem join.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let traversal = wait_for_status(
        &listen,
        "/local/designer/soname-providers?closure=..%2F..%2Fetc",
        Duration::from_secs(5),
    );
    let missing = wait_for_status(
        &listen,
        "/local/designer/soname-providers",
        Duration::from_secs(5),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(traversal.expect("traversing closure name"), 400);
    assert_eq!(missing.expect("no closure name"), 400);
}

#[test]
fn serve_data_dir_picks_up_state_created_after_startup() {
    // A packaged node starts dispatch-web before designer-run creates the
    // journal, before the dispatcher builds the search index, and before
    // any scratch build or publish. Each must show up without a restart.
    let tmp = make_tree();
    let layout = deploy_env::Layout::under(tmp.path());
    let journal = layout.component("designer").join("journal.sqlite");
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let get = |path: &str| try_get(&listen, path).expect(path);

    let (status, body) = get("/local/designer/targets/t1");
    assert_eq!(status, 404, "body = {body}");
    assert!(body.contains("designer-run creates it"), "body = {body}");
    let (status, body) = get("/local/search?q=zlib");
    assert_eq!(status, 404, "body = {body}");
    assert!(body.contains("search index not built yet"), "body = {body}");
    let (status, body) = get("/local/scratch");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"attempts\":[]"), "body = {body}");
    assert_eq!(get("/local/repos/Dev").0, 404);
    assert!(!journal.exists(), "a read must never create the journal");
    assert!(!layout.scratch_repos().exists(), "a read must never create the scratch root");

    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    rusqlite::Connection::open(&journal)
        .unwrap()
        .execute_batch(
            "CREATE TABLE targets (id TEXT, name TEXT, state TEXT, topo_rank INTEGER,
                                   upstream TEXT, recipe_path TEXT, attempts_used INTEGER,
                                   blocked_on TEXT, created_at TEXT, updated_at TEXT);",
        )
        .unwrap();
    drop(repo_search::open_or_init(&layout.state().join("search.sqlite")).unwrap());
    let pkg_dir = layout.scratch_repos().join("01KSJOBA/pkgs/hello/bin/1.0.0/3/x86_64");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(pkg_dir.join("pkg-meta"), MINIMAL_PKG_META).unwrap();
    let dev = layout.repos().join("Dev");
    std::fs::create_dir_all(dev.join("metadata")).unwrap();
    std::fs::create_dir_all(dev.join("pkgs")).unwrap();

    let (status, body) = get("/local/designer/targets/t1");
    assert_eq!(status, 404, "body = {body}");
    assert!(body.contains("target not found"), "body = {body}");
    let (status, body) = get("/local/search?q=zlib");
    assert_eq!(status, 200, "body = {body}");
    let (status, body) = get("/local/scratch");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("01KSJOBA"), "body = {body}");
    let (status, body) = get("/local/repos/Dev");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"pending\":true"), "body = {body}");

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn serve_data_dir_local_packages_empty_when_nothing_published() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/local/packages");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = result.expect("/local/packages");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"repos_included\":[]"), "body = {body}");
}

#[test]
fn serve_data_dir_local_package_contents_renders_pkg_meta() {
    // Spin dispatch-web on a synthetic stage repo. The /contents
    // route walks <stage>/pkgs/<name>/*/<ver>/<rel>/<arch>/pkg-meta
    // -- targets.json content is ignored (empty targets{}), but it must
    // parse as TUF metadata: repo enumeration routes through
    // repos::load_view, which skips repos whose targets.json won't
    // deserialize. It exists so the stage repo counts as "populated"
    // and LocalPackages gets wired.
    let tmp = make_tree();
    let metadata = statedir(tmp.path()).join("repos").join("stage-dev").join("metadata");
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::write(
        metadata.join("targets.json"),
        r#"{"signed":{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{}},"signatures":[]}"#,
    )
    .unwrap();
    let pkg_dir = statedir(tmp.path())
        .join("repos")
        .join("stage-dev")
        .join("pkgs")
        .join("hello")
        .join("bin")
        .join("1.0.0")
        .join("3")
        .join("x86_64");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(pkg_dir.join("pkg-meta"), MINIMAL_PKG_META).unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/local/packages/hello/1.0.0/3/contents");
    let _ = child.kill();
    let _ = child.wait();

    let (status, body) = result.expect("/local/packages/.../contents");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("hello 1.0.0-3.x86_64"), "body = {body}");
    assert!(body.contains("/usr/bin/hello"), "body = {body}");
    assert!(body.contains("1 subpackage"), "body = {body}");
}

#[test]
fn serve_data_dir_local_scratch_job_filter_scopes_to_one_attempt() {
    // Two scratch attempts on disk; ?job= must return only the named
    // one, a swept job-id an empty attempts list, and a malformed
    // job-id a 400.
    let tmp = make_tree();
    for job in ["01KSJOBA", "01KSJOBB"] {
        let pkg_dir = deploy_env::Layout::under(tmp.path())
            .scratch_repos()
            .join(job)
            .join("pkgs")
            .join("hello")
            .join("bin")
            .join("1.0.0")
            .join("3")
            .join("x86_64");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("pkg-meta"), MINIMAL_PKG_META).unwrap();
    }

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let scoped = try_get(&listen, "/local/scratch?job=01KSJOBA");
    let swept = try_get(&listen, "/local/scratch?job=01KSGONE");
    let bad = try_get(&listen, "/local/scratch?job=..");
    let _ = child.kill();
    let _ = child.wait();

    let (status, body) = scoped.expect("/local/scratch?job=01KSJOBA");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("01KSJOBA"), "body = {body}");
    assert!(!body.contains("01KSJOBB"), "body = {body}");
    assert!(body.contains("\"pkg_metas\":1"), "body = {body}");

    let (status, body) = swept.expect("/local/scratch?job=01KSGONE");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"attempts\":[]"), "body = {body}");

    let (status, body) = bad.expect("/local/scratch?job=..");
    assert_eq!(status, 400, "body = {body}");
}

#[test]
fn serve_data_dir_local_package_contents_404_when_stage_repo_absent() {
    // No stage-repo metadata wired -> LocalPackages is unset and
    // the /contents route declines cleanly (rather than 500ing on
    // a missing parent or returning a misleading empty body).
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(
        &listen,
        "/local/packages/hello/1.0.0/3/contents",
        Duration::from_secs(5),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/packages/.../contents"), 404);
}

const MINIMAL_PKG_META: &str = r#"[package]
name    = "hello"
subpkg  = "bin"
version = "1.0.0"
release = 3
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 2907

[deps.requires]
[deps.provides]
[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "NOASSERTION"
files = []

[[files]]
mode = "0755"
path = "/usr"
type = "directory"

[[files]]
type = "regular"
mode = "0755"
path = "/usr/bin/hello"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 12345

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#;

#[test]
fn serve_data_dir_local_repos_empty_when_repo_root_absent() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/local/repos");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = result.expect("/local/repos");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"repos\":[]"), "body = {body}");
}

#[test]
fn serve_data_dir_local_repos_enumerates_stage_repos() {
    let tmp = make_tree();
    for repo in ["stage-dev", "stage-baseos"] {
        let meta = statedir(tmp.path())
            .join("repos")
            .join(repo)
            .join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("targets.json"),
            r#"{"signed":{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{}},"signatures":[]}"#,
        )
        .unwrap();
    }

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/local/repos");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = result.expect("/local/repos");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"stage-baseos\""), "body = {body}");
    assert!(body.contains("\"stage-dev\""), "body = {body}");
}

#[test]
fn serve_data_dir_local_stages_empty_when_nothing_built() {
    // Bare data dir: no catalog/ and no repos yet -> an empty chain, which
    // fills in as repos appear, rather than a 404 frozen at startup.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let result = wait_for_status(&listen, "/local/stages", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/stages"), 200);
}

#[test]
fn serve_data_dir_local_stages_derives_chain_from_repo_root() {
    let tmp = make_tree();
    // Native-base chain naming (Seed -> Buildroot-N.M -> Base -> Common),
    // per the seed/buildroot/base rework. Seed floors on the upstream RPMs
    // (no repo buildroot); Buildroot-1.1 floors on Seed.
    for repo in ["Seed", "Buildroot-1.1"] {
        let meta = statedir(tmp.path()).join("repos").join(repo).join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("targets.json"),
            r#"{"signed":{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{}},"signatures":[]}"#,
        )
        .unwrap();
    }

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/local/stages");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = result.expect("/local/stages");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"repo_name\":\"Seed\""), "body = {body}");
    assert!(body.contains("\"repo_name\":\"Buildroot-1.1\""), "body = {body}");
    // The edge Buildroot-1.1 draws: it floors on Seed.
    assert!(body.contains("\"buildroot_repo\":\"Seed\""), "body = {body}");
    assert!(body.contains("\"fixed_point\":null"), "body = {body}");
}

#[test]
fn serve_data_dir_local_trust_404_when_absent() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/local/trust", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/trust"), 404);
}

#[test]
fn serve_data_dir_local_diskfree_reports_space() {
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/local/diskfree");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = result.expect("/local/diskfree");
    assert_eq!(status, 200, "body = {body}");
    assert!(body.contains("\"free_bytes\""), "body = {body}");
    assert!(body.contains("\"total_bytes\""), "body = {body}");
    assert!(body.contains("\"volumes\""), "body = {body}");
}

#[test]
fn serve_data_dir_designer_route_is_mounted_and_proxied() {
    // The /designer/v1/* route is mounted in trivial-startup mode
    // and proxies to <data-dir>/state/designer-api.sock. With no
    // designer-api running, the proxy fails to connect and returns
    // 502 -- proving the route is wired (a 404 would mean it never
    // reached the proxy).
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let result = try_get(&listen, "/designer/v1/healthz");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = result.expect("/designer/v1/healthz");
    assert_eq!(status, 502, "expected bad-gateway (route mounted, designer-api down); body = {body}");
    assert!(body.contains("designer-api.sock"), "body = {body}");
}

#[test]
fn serve_data_dir_review_diff_routes_are_mounted_and_proxied() {
    // The read-only review-diff routes are mounted with the viewer
    // token injected, ahead of the catch-all /designer/v1/* proxy.
    // They must still reach the proxy (502 with designer-api down),
    // proving the more-specific routes coexist with the wildcard and
    // did not shadow into a 404.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));
    let attempt = try_get(&listen, "/designer/v1/attempts/01J-PLACEHOLDER/diff");
    let proposal = try_get(&listen, "/designer/v1/proposals/01J-PLACEHOLDER/diff");
    let _ = child.kill();
    let _ = child.wait();
    let (status, body) = attempt.expect("attempts diff");
    assert_eq!(status, 502, "attempts diff should reach the proxy; body = {body}");
    assert!(body.contains("designer-api.sock"), "body = {body}");
    let (status, body) = proposal.expect("proposals diff");
    assert_eq!(status, 502, "proposals diff should reach the proxy; body = {body}");
    assert!(body.contains("designer-api.sock"), "body = {body}");
}

#[test]
fn serve_explicit_config_local_diskfree_404() {
    // Explicit-config form has no data-dir -> /local/diskfree 404,
    // and the header indicator stays hidden.
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/local/diskfree", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/diskfree"), 404);
}

#[test]
fn serve_data_dir_local_recipe_nvr_reads_recipe_toml() {
    // Spin up dispatch-web with a data-dir, drop a recipe.toml
    // into a sibling temp dir, and hit /local/recipe-nvr with
    // its absolute path under the registries root.
    let tmp = make_tree();
    let recipe_dir = statedir(tmp.path()).join("recipes/scratch/tar");
    std::fs::create_dir_all(&recipe_dir).unwrap();
    std::fs::write(
        recipe_dir.join("recipe.toml"),
        "[recipe]\nname    = \"tar\"\nversion = \"1.35\"\nrelease = 2\n",
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let q = format!(
        "/local/recipe-nvr?path={}",
        urlencode(recipe_dir.to_str().unwrap()),
    );

    // First wait for the server to come up via a path it always
    // serves (the static index), then issue the real request --
    // wait_for_status can't carry the query string we need below.
    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));

    let result = (|| -> Result<String, String> {
        let mut last_err = String::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match try_get(&listen, &q) {
                Ok((200, body)) => return Ok(body),
                Ok((s, b)) => last_err = format!("status {s}, body {b}"),
                Err(e) => last_err = e,
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(last_err)
    })();
    let _ = child.kill();
    let _ = child.wait();
    let body = result.expect("/local/recipe-nvr");
    assert!(body.contains("\"name\":\"tar\""), "body={body}");
    assert!(body.contains("\"version\":\"1.35\""), "body={body}");
    assert!(body.contains("\"release\":2"), "body={body}");
}

#[test]
fn serve_data_dir_local_recipe_toml_returns_raw_text() {
    // Companion to the recipe-nvr smoke test: /local/recipe-toml
    // returns recipe.toml verbatim so the build-detail inspector
    // can show a scratch recipe in full.
    let tmp = make_tree();
    let recipe_dir = statedir(tmp.path()).join("state/scratch/tar");
    std::fs::create_dir_all(&recipe_dir).unwrap();
    let recipe_body = "[recipe]\nname    = \"tar\"\nversion = \"1.35\"\nrelease = 2\n";
    std::fs::write(recipe_dir.join("recipe.toml"), recipe_body).unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let q = format!(
        "/local/recipe-toml?path={}",
        urlencode(recipe_dir.to_str().unwrap()),
    );
    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));

    let result = (|| -> Result<String, String> {
        let mut last_err = String::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match try_get(&listen, &q) {
                Ok((200, body)) => return Ok(body),
                Ok((s, b)) => last_err = format!("status {s}, body {b}"),
                Err(e) => last_err = e,
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(last_err)
    })();
    let _ = child.kill();
    let _ = child.wait();
    let body = result.expect("/local/recipe-toml");
    assert_eq!(body, recipe_body, "body={body}");
}

#[test]
fn serve_data_dir_local_recipe_files_lists_candidate_dir() {
    // /local/recipe-files reads the whole candidate dir so the
    // designer target page can show a proposal's recipe.toml +
    // patches + sources in full.
    let tmp = make_tree();
    let recipe_dir = statedir(tmp.path()).join("designer/candidates/bzip2/01J");
    std::fs::create_dir_all(recipe_dir.join("patches")).unwrap();
    std::fs::write(
        recipe_dir.join("recipe.toml"),
        "[recipe]\nname    = \"bzip2\"\nversion = \"1.0.8\"\nrelease = 1\n",
    )
    .unwrap();
    std::fs::write(
        recipe_dir.join("patches").join("0002-deterministic-ar.patch"),
        "--- a/Makefile\n+++ b/Makefile\n",
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let q = format!(
        "/local/recipe-files?path={}",
        urlencode(recipe_dir.to_str().unwrap()),
    );
    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));

    let result = (|| -> Result<String, String> {
        let mut last_err = String::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match try_get(&listen, &q) {
                Ok((200, body)) => return Ok(body),
                Ok((s, b)) => last_err = format!("status {s}, body {b}"),
                Err(e) => last_err = e,
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(last_err)
    })();
    let _ = child.kill();
    let _ = child.wait();
    let body = result.expect("/local/recipe-files");
    assert!(body.contains("recipe.toml"), "body={body}");
    assert!(
        body.contains("patches/0002-deterministic-ar.patch"),
        "body={body}"
    );
    assert!(body.contains("deterministic"), "body={body}");
}

#[test]
fn serve_data_dir_recipe_routes_refuse_dirs_outside_the_recipe_roots() {
    let tmp = make_tree();
    let keys = statedir(tmp.path()).join("keys");
    std::fs::write(keys.join("auth.seed"), "00".repeat(32)).unwrap();
    std::fs::write(keys.join("recipe.toml"), "[recipe]\nname = \"k\"\nversion = \"1\"\nrelease = 1\n")
        .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let _ = wait_for_status(&listen, "/", Duration::from_secs(5));

    let mut got = Vec::new();
    for route in ["recipe-files", "recipe-toml", "recipe-nvr"] {
        for dir in [keys.to_str().unwrap(), "/etc"] {
            let q = format!("/local/{route}?path={}", urlencode(dir));
            got.push((q.clone(), try_get(&listen, &q)));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    for (q, res) in got {
        let (status, body) = res.expect(&q);
        assert_eq!(status, 403, "{q}: body={body}");
        assert!(!body.contains("0000"), "{q} leaked the seed: {body}");
    }
}

/// Minimal URL-encoder for the test's `path=` query value. Only
/// percent-encodes the characters likely to appear in tempdir
/// paths (`/` is allowed in the query string; the slashes here
/// are intentional). Keeps the smoke tests free of pulling in a
/// urlencoding crate.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'
            | b'-' | b'_' | b'.' | b'~' | b'/' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[test]
fn serve_explicit_config_local_catalog_404() {
    // Explicit-config form has no data-dir -> /local/catalog 404.
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/local/catalog", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/catalog"), 404);
}

#[test]
fn serve_data_dir_mints_token_from_dev_seed() {
    // auth-dev.seed.hex on disk -> in-process Viewer-token mint.
    // The token itself can't be tested over the wire without a
    // stub dispatcher (tests/proxy.rs covers that surface), but we
    // can assert the startup banner reports the mint.
    let tmp = make_tree();
    std::fs::write(
        statedir(tmp.path()).join("keys").join("auth-dev.seed.hex"),
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933\n",
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, stderr_buf) = spawn_web(&mut cmd);

    let result = wait_for_get(&listen, "/", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    result.expect("GET /");

    let stderr = stderr_buf.lock().unwrap().clone();
    assert!(stderr.contains("minted in-process"), "stderr = {stderr:?}");
    assert!(stderr.contains("auth-dev.seed.hex"), "stderr = {stderr:?}");
}

#[test]
fn serve_api_proxy_path_returns_502_when_uds_missing() {
    // No dispatcher behind /tmp/dispatch-web-smoke-nonexistent.sock --
    // proxy should answer 502 (rather than crash) and stay alive for
    // subsequent requests. End-to-end forwarding against a real stub
    // dispatcher lives in tests/proxy.rs.
    let mut cmd = Command::new(bin());
    cmd.args([
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--socket",
        "/tmp/dispatch-web-smoke-nonexistent.sock",
    ]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/api/v1/runs", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let status = result.expect("GET /api/v1/runs");
    assert_eq!(status, 502);
}

// Spawn the dispatch-web binary (caller passes the `serve ...` args
// except --listen, which must be 127.0.0.1:0). Returns the child, the
// kernel-assigned listen address learned from the startup banner, and
// a buffer accumulating the child's stderr. Binding :0 in the child
// and learning the port avoids the TOCTOU where pre-binding a port
// here, dropping the listener, and re-binding it in the child loses a
// race to a parallel test binary for the freed port.
/// The durable state root inside a re-rooted tree.
fn statedir(tmp: &std::path::Path) -> std::path::PathBuf {
    tmp.join("var/lib/dispatcher")
}

/// A re-rooted deployment tree: `--root <tmp>` puts /etc, /var and /run
/// underneath it, so a spawned dispatch-web never touches the host's.
fn make_tree() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::create_dir_all(statedir(tmp.path()).join("state")).unwrap();
    std::fs::create_dir_all(statedir(tmp.path()).join("keys")).unwrap();
    tmp
}

fn spawn_web(cmd: &mut Command) -> (std::process::Child, String, Arc<Mutex<String>>) {
    let mut child = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn dispatch-web");
    let stderr = child.stderr.take().expect("piped stderr");
    let (addr, buf) = read_bound_addr(stderr);
    (child, addr, buf)
}

fn read_bound_addr(stderr: std::process::ChildStderr) -> (String, Arc<Mutex<String>>) {
    let buf = Arc::new(Mutex::new(String::new()));
    let mut reader = BufReader::new(stderr);
    let marker = "serving on http://";
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read dispatch-web stderr");
        if n == 0 {
            panic!("dispatch-web exited before binding a port");
        }
        let addr = line.split(marker).nth(1).map(|rest| {
            rest.split_whitespace()
                .next()
                .expect("address after marker")
                .to_string()
        });
        buf.lock().unwrap().push_str(&line);
        if let Some(addr) = addr {
            let buf2 = buf.clone();
            std::thread::spawn(move || {
                let mut rest = String::new();
                let _ = reader.read_to_string(&mut rest);
                buf2.lock().unwrap().push_str(&rest);
            });
            return (addr, buf);
        }
    }
}

fn wait_for_get(addr: &str, path: &str, deadline: Duration) -> Result<String, String> {
    wait_for_get_full(addr, path, deadline).map(|(_, body)| body)
}

fn wait_for_get_full(
    addr: &str,
    path: &str,
    deadline: Duration,
) -> Result<(String, String), String> {
    let start = std::time::Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < deadline {
        match try_get_full(addr, path) {
            Ok((_status, head, body)) => return Ok((head, body)),
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out: last error {last_err}"))
}

fn wait_for_status(addr: &str, path: &str, deadline: Duration) -> Result<u16, String> {
    let start = std::time::Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < deadline {
        match try_get(addr, path) {
            Ok((status, _)) => return Ok(status),
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out: last error {last_err}"))
}

fn try_get(addr: &str, path: &str) -> Result<(u16, String), String> {
    let (status, _head, body) = try_get_full(addr, path)?;
    Ok((status, body))
}

fn try_get_full(addr: &str, path: &str) -> Result<(u16, String, String), String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no header/body split")?;
    let first_line = head.lines().next().ok_or("empty response")?;
    let status: u16 = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad status line: {first_line:?}"))?;
    Ok((status, head.to_string(), body.to_string()))
}

#[test]
fn serve_data_dir_local_images_404_when_the_store_is_absent() {
    // The distinction the reason exists to draw: this host has no image
    // store, which is not the same as having composed nothing yet.
    let tmp = make_tree();
    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let result = wait_for_status(&listen, "/local/images", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(result.expect("/local/images"), 404);
}

#[test]
fn serve_data_dir_local_images_projects_a_published_build() {
    let tmp = make_tree();
    let build = statedir(tmp.path())
        .join("images")
        .join("generic-cloud")
        .join("builds")
        .join("j-1");
    std::fs::create_dir_all(&build).unwrap();
    std::fs::write(build.join("generic-cloud.qcow2"), b"bytes").unwrap();
    std::fs::write(
        build.join("image.json"),
        br#"{"schema":1,"composition":"generic-cloud","type":"disk","build_id":"j-1",
             "run_id":"r-1","started_at":"2026-09-06T00:00:00Z",
             "finished_at":"2026-09-06T01:00:00Z","composition_sha256":"abc",
             "artifact":"generic-cloud.qcow2","total_bytes":5,
             "files":[{"path":"generic-cloud.qcow2","sha256":"aa","size":5}],
             "closure":[{"name":"glibc","subpkg":"lib","version":"2.41","release":3,
                         "digest":"d1"}]}"#,
    )
    .unwrap();
    std::fs::write(build.join("image.json.sig"), "ed25519 kid abcdef\n").unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let list = wait_for_get(&listen, "/local/images", Duration::from_secs(5));
    let detail = wait_for_get(
        &listen,
        "/local/images/generic-cloud/j-1",
        Duration::from_secs(5),
    );
    let _ = child.kill();
    let _ = child.wait();

    let list = list.expect("/local/images");
    assert!(list.contains("generic-cloud"), "{list}");
    assert!(list.contains("\"build_id\":\"j-1\""), "{list}");
    assert!(list.contains("\"signed\":true"), "{list}");

    // The manifest is passed through, so the detail view carries what the
    // artifact itself says -- including the closure, which is what makes
    // "did this ship the vulnerable glibc" answerable a year from now.
    let detail = detail.expect("/local/images/generic-cloud/j-1");
    assert!(detail.contains("\"composition\":\"generic-cloud\""), "{detail}");
    assert!(detail.contains("glibc"), "{detail}");
    assert!(detail.contains("ed25519 kid abcdef"), "{detail}");
}

/// A closure's images are an image store under the closure, read by the same
/// loader; a closure that has composed nothing reads as an empty store.
#[test]
fn serve_data_dir_local_closure_images_projects_a_closure_build() {
    let tmp = make_tree();
    let closures = statedir(tmp.path()).join("designer/closures");
    let build = closures.join("gnome51/images/live-usb/builds/j-7");
    std::fs::create_dir_all(&build).unwrap();
    std::fs::create_dir_all(closures.join("quiet/store")).unwrap();
    std::fs::write(build.join("live-usb.img"), b"bytes").unwrap();
    std::fs::write(
        build.join("image.json"),
        br#"{"schema":1,"composition":"live-usb","type":"disk","build_id":"j-7",
             "run_id":"r-7","started_at":"2026-10-16T00:00:00Z",
             "finished_at":"2026-10-16T01:00:00Z","composition_sha256":"abc",
             "artifact":"live-usb.img","total_bytes":5,
             "files":[{"path":"live-usb.img","sha256":"aa","size":5}],
             "repos":[{"name":"closure","path":"/x/store","trust_key":"ab"}],
             "closure":[{"name":"gnome-shell","subpkg":"bin","version":"51.0","release":1,
                         "digest":"d1"}]}"#,
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let base = "/local/designer/closures";
    let list = wait_for_get(&listen, &format!("{base}/gnome51/images"), Duration::from_secs(5));
    let detail = wait_for_get(
        &listen,
        &format!("{base}/gnome51/images/live-usb/j-7"),
        Duration::from_secs(5),
    );
    let quiet = wait_for_get(&listen, &format!("{base}/quiet/images"), Duration::from_secs(5));
    let bad = wait_for_status(&listen, &format!("{base}/..%2f..%2fetc/images"), Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    let list = list.expect("closure images");
    assert!(list.contains("\"build_id\":\"j-7\""), "{list}");
    let detail = detail.expect("closure image build");
    assert!(detail.contains("gnome-shell"), "{detail}");
    assert!(detail.contains("\"closure\""), "{detail}");
    let quiet = quiet.expect("empty closure images");
    assert!(quiet.contains("\"compositions\":[]"), "{quiet}");
    assert_eq!(bad.expect("traversal"), 400);
}

/// Both path components become path segments, so `..` in either would walk
/// out of the store and hand back an arbitrary file.
#[test]
fn serve_data_dir_local_image_build_rejects_traversal() {
    let tmp = make_tree();
    std::fs::create_dir_all(statedir(tmp.path()).join("images")).unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["serve", "--root"]).arg(tmp.path()).args(["--listen", "127.0.0.1:0"]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);

    let a = wait_for_status(&listen, "/local/images/..%2f..%2fetc/j-1", Duration::from_secs(5));
    let b = wait_for_status(&listen, "/local/images/generic-cloud/..", Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(a.expect("traversal in composition"), 400);
    assert_eq!(b.expect("traversal in build"), 400);
}

fn status_with_host(addr: &str, host: &str) -> u16 {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf);
    text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap()
}

#[test]
fn serve_refuses_a_foreign_host_header_unless_allowed() {
    let mut cmd = Command::new(bin());
    cmd.args([
        "serve", "--listen", "127.0.0.1:0", "--socket", "/tmp/unused.sock",
        "--allow-host", "dash.example",
    ]);
    let (mut child, listen, _stderr) = spawn_web(&mut cmd);
    let statuses = wait_for_get(&listen, "/", Duration::from_secs(5)).map(|_| {
        ["attacker.example:8081", "dash.example", listen.as_str()].map(|h| status_with_host(&listen, h))
    });
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(statuses.expect("GET /"), [421, 200, 200]);
}
