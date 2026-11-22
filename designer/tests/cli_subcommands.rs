//! Exit-code and output contract for the subcommands cli_arg_contract.rs does not cover,
//! each run against a `--root` tempdir.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_smech-curate");

fn run_in(root: &Path, args: &[&str]) -> Output {
    Command::new(BIN).arg("--root").arg(root).args(args).output().unwrap()
}

fn run(args: &[&str]) -> Output {
    let t = tempfile::tempdir().unwrap();
    run_in(t.path(), args)
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn usage_error(args: &[&str], needle: &str) {
    let out = run(args);
    assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    assert!(stderr(&out).contains(needle), "{args:?}: {}", stderr(&out));
}

fn init(root: &Path) {
    let out = run_in(root, &["init"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

fn scan_entry(recipe: &str, sha: &str, status: &str) -> String {
    format!(
        "[[license_scans]]\nrecipe_name = \"{recipe}\"\nsource_sha256s = \"{sha}\"\n\
         scan_id = \"scan-{recipe}-{status}\"\naggregate = \"MIT\"\nunknown_unresolved = 0\n\
         status = \"{status}\"\nattached_by = \"test\"\nattached_at = \"2026-10-01T00:00:00Z\"\n\n"
    )
}

fn bundle(dir: &Path, file: &str, entries: &[String]) -> PathBuf {
    let path = dir.join(file);
    let mut body =
        String::from("[meta]\nformat = \"designer-license-scan-bundle\"\nversion = 1\n\n");
    for e in entries {
        body.push_str(e);
    }
    std::fs::write(&path, body).unwrap();
    path
}

fn registry(root: &Path, recipes: &[(&str, &str)]) -> PathBuf {
    let reg = root.join("registry");
    let mut index = String::new();
    for (name, source) in recipes {
        let dir = reg.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\n{source}\n"),
        )
        .unwrap();
        index.push_str(&format!("[[recipe]]\npath = \"recipes/{name}\"\n"));
    }
    std::fs::write(reg.join("registry.toml"), index).unwrap();
    reg
}

fn malware_dir(root: &Path) {
    std::fs::create_dir_all(root.join("var/lib/dispatcher/malware")).unwrap();
}

#[test]
fn status_reports_the_schema_and_refuses_a_positional() {
    usage_error(&["status", "/var/lib/x"], "unexpected argument");
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    let out = run_in(t.path(), &["status"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains(&format!("schema_version = {}", designer::SCHEMA_VERSION)), "{s}");
    assert!(s.contains("closures"), "{s}");
}

#[test]
fn dashboard_prints_a_snapshot_and_refuses_a_positional() {
    usage_error(&["dashboard", "extra"], "unexpected argument");
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    let out = run_in(t.path(), &["dashboard"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn load_closure_needs_its_spec() {
    usage_error(&["load-closure"], "missing <closure.toml>");
}

#[test]
fn run_rejects_bad_flags_before_doing_anything() {
    usage_error(&["run", "--bogus"], "unknown flag");
    usage_error(&["run", "--poll"], "--poll needs a value");
    usage_error(&["run", "--watch", "--poll", "0"], "positive integer");
    usage_error(&["run", "--once", "--watch"], "mutually exclusive");
}

#[test]
fn license_export_usage_errors() {
    usage_error(&["license-export", "--bogus"], "unknown flag");
    usage_error(&["license-export", "--out"], "--out needs a value");
    let out = run(&["license-export"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("no journal"), "{}", stderr(&out));
}

#[test]
fn license_import_usage_errors() {
    usage_error(&["license-import", "--bogus"], "unknown flag");
    usage_error(&["license-import", "a.toml", "b.toml"], "unexpected extra argument");
}

#[test]
fn license_export_import_round_trips_between_nodes() {
    let a = tempfile::tempdir().unwrap();
    init(a.path());
    let seed = bundle(a.path(), "seed.toml", &[scan_entry("zlib", "aa", "auto")]);
    let out = run_in(a.path(), &["license-import", seed.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("1 inserted"), "{}", stdout(&out));

    let exported = a.path().join("export.toml");
    let out = run_in(a.path(), &["license-export", "--out", exported.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = std::fs::read_to_string(&exported).unwrap();
    assert!(text.contains("recipe_name = \"zlib\""), "{text}");

    let out = run_in(a.path(), &["license-export"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run_in(a.path(), &["license-import"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("0 inserted, 0 superseded, 1 skipped"), "{}", stdout(&out));

    let b = tempfile::tempdir().unwrap();
    init(b.path());
    let out = run_in(b.path(), &["license-import", exported.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("inserted: "), "{}", stdout(&out));
    assert!(stdout(&out).contains("1 inserted"), "{}", stdout(&out));
}

#[test]
fn license_import_adopts_a_settled_remote_verdict_only_with_trust() {
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    let open = bundle(t.path(), "open.toml", &[scan_entry("zlib", "aa", "needs_review")]);
    assert!(run_in(t.path(), &["license-import", open.to_str().unwrap()]).status.success());
    let settled = bundle(t.path(), "settled.toml", &[scan_entry("zlib", "aa", "auto")]);
    let settled = settled.to_str().unwrap();

    let out = run_in(t.path(), &["license-import", settled]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("0 superseded, 0 skipped, 1 untrusted"), "{}", stdout(&out));

    let out = run_in(t.path(), &["license-import", "--trust", settled]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("1 superseded, 0 skipped, 0 untrusted"), "{}", stdout(&out));
}

#[test]
fn license_gaps_usage_errors() {
    usage_error(&["license-gaps", "--bogus"], "unknown flag");
    usage_error(&["license-gaps", "--registry"], "--registry needs a value");
    usage_error(&["license-gaps"], "no journal");
}

#[test]
fn license_gaps_reports_the_unscanned_recipe_and_exits_nonzero() {
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    let reg = registry(
        t.path(),
        &[
            ("zlib", "name = \"main\"\nurl = \"https://example.org/z.tar\"\nsha256 = \"aa\""),
            ("xz", "name = \"main\"\nurl = \"https://example.org/x.tar\"\nsha256 = \"bb\""),
        ],
    );
    let seed = bundle(t.path(), "seed.toml", &[scan_entry("zlib", "aa", "auto")]);
    assert!(run_in(t.path(), &["license-import", seed.to_str().unwrap()]).status.success());

    let out = run_in(t.path(), &["license-gaps", "--registry", reg.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("checked 2 recipe(s): 1 covered, 0 scanned now, 1 gap(s)"), "{s}");
    assert!(s.contains("xz"), "{s}");
}

#[test]
fn malware_rules_usage_errors() {
    usage_error(&["malware-rules", "--bogus"], "unknown flag");
    usage_error(&["malware-rules"], "not enabled");
    let t = tempfile::tempdir().unwrap();
    malware_dir(t.path());
    let out = run_in(t.path(), &["malware-rules", "--promote", "archive.anomaly"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("need --by"), "{}", stderr(&out));
    let out = run_in(t.path(), &["malware-rules", "--retire", "archive.anomaly", "--by", "t"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--retire needs --reason"), "{}", stderr(&out));
}

#[test]
fn malware_rules_lists_and_promotes_under_the_test_root() {
    let t = tempfile::tempdir().unwrap();
    malware_dir(t.path());
    let out = run_in(t.path(), &["malware-rules"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains(&format!("ruleset {}", autobuilder_malware::RULESET_VERSION)), "{s}");
    assert!(s.contains("archive.anomaly"), "{s}");

    let out = run_in(t.path(), &["malware-rules", "--promote", "archive.anomaly", "--by", "tester"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("promoted archive.anomaly"), "{}", stdout(&out));
    assert!(t.path().join("var/lib/dispatcher/malware/journal.sqlite").is_file());
}

fn tiny_tar() -> (Vec<u8>, String) {
    use sha2::{Digest, Sha256};
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(2);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, "app-1/a.c", &b"x\n"[..]).unwrap();
    let bytes = builder.into_inner().unwrap();
    let sha = format!("{:x}", Sha256::digest(&bytes));
    (bytes, sha)
}

/// A dispatcher on `<root>/run/dispatcher/api.sock` answering every
/// request with `body`, for the commands that read its topology.
fn topology_dispatcher(root: &Path, body: String) {
    use std::io::{Read, Write};
    std::fs::create_dir_all(root.join("var/lib/dispatcher/keys")).unwrap();
    std::fs::write(root.join("var/lib/dispatcher/keys/designer.token"), "tok\n").unwrap();
    let socket = root.join("run/dispatcher/api.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let _ = write!(
                conn,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
}

/// T3 (review 2026-10-27): the stage repos the topology names reach the
/// sweep's source fetch, so a tarball held only in a repo's sources/
/// store scans with its upstream gone.
#[test]
fn malware_gaps_scans_a_tarball_from_a_stage_repo_store() {
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    malware_dir(t.path());
    let (bytes, sha) = tiny_tar();
    let repo = t.path().join("repos/stage");
    let held = repo_layout::sources_path(&repo, &sha).unwrap();
    std::fs::create_dir_all(held.parent().unwrap()).unwrap();
    std::fs::write(&held, &bytes).unwrap();
    let gone = format!("file://{}/gone.tar", t.path().display());
    let reg = registry(t.path(), &[("app", &format!("name = \"main\"\nurl = \"{gone}\"\nsha256 = \"{sha}\""))]);
    let topology = serde_json::json!({
        "registries": [{ "name": "base", "local_path": reg }],
        "repos": [{ "name": "stage", "root": repo, "realizes": "base", "primary": true }],
    });
    topology_dispatcher(t.path(), topology.to_string());

    let out = run_in(t.path(), &["malware-gaps", "--registry", reg.to_str().unwrap(), "--registry-only", "--scan"]);
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("1 scanned"), "{}", stdout(&out));
}

/// The sweep reads the dispatcher's source cache, the one its worker
/// seeds, so a recipe whose upstream is gone still scans.
#[test]
fn malware_gaps_scans_a_tarball_from_the_dispatcher_cache() {
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    malware_dir(t.path());
    let (bytes, sha) = tiny_tar();
    let held = t.path().join("var/lib/dispatcher/state/cache").join(&sha[..2]).join(&sha[2..4]).join(&sha);
    std::fs::create_dir_all(held.parent().unwrap()).unwrap();
    std::fs::write(&held, &bytes).unwrap();
    let gone = format!("file://{}/gone.tar", t.path().display());
    let reg = registry(t.path(), &[("app", &format!("name = \"main\"\nurl = \"{gone}\"\nsha256 = \"{sha}\""))]);

    let out = run_in(t.path(), &["malware-gaps", "--registry", reg.to_str().unwrap(), "--registry-only", "--scan"]);
    assert!(stderr(&out).contains("reading sources from cache"), "{}", stderr(&out));
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("1 scanned"), "{}", stdout(&out));
}

/// A license-api on the socket `init` configures under `root`, sending
/// each request's path and chunk labels down the channel. Every finish
/// reports ISC.
fn license_api(root: &Path) -> std::sync::mpsc::Receiver<(String, Vec<String>)> {
    use std::io::{BufRead, BufReader, Read, Write};
    let socket = root.join("run/license-api/license-api.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            let mut r = BufReader::new(conn);
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let labels = body["submissions"]
                .as_array()
                .map(|a| a.iter().filter_map(|s| s["label"].as_str().map(String::from)).collect())
                .unwrap_or_default();
            let resp = match path.as_str() {
                "/license/v1/scan/begin" => serde_json::json!({ "session_id": "S1" }),
                "/license/v1/scan/finish" => serde_json::json!({
                    "scan_id": "01STUBSCAN",
                    "aggregate": { "spdx": "ISC" },
                    "stats": { "submitted": 1, "low_confidence": 0 },
                }),
                _ => serde_json::json!({}),
            }
            .to_string();
            let _ = tx.send((path, labels));
            let _ = write!(
                r.into_inner(),
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                resp.len()
            );
        }
    });
    rx
}

/// T3 (review 2026-10-27): --scan streams a recipe's sources, here held
/// only in a topology stage repo, through license-api and records the
/// verdict, so the next plain run counts the recipe covered.
#[test]
fn license_gaps_scan_records_a_verdict_from_a_stage_repo_store() {
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    let (bytes, sha) = tiny_tar();
    let repo = t.path().join("repos/stage");
    let held = repo_layout::sources_path(&repo, &sha).unwrap();
    std::fs::create_dir_all(held.parent().unwrap()).unwrap();
    std::fs::write(&held, &bytes).unwrap();
    let gone = format!("file://{}/gone.tar", t.path().display());
    let reg = registry(t.path(), &[("app", &format!("name = \"main\"\nurl = \"{gone}\"\nsha256 = \"{sha}\""))]);
    let topology = serde_json::json!({
        "registries": [{ "name": "base", "local_path": reg }],
        "repos": [{ "name": "stage", "root": repo, "realizes": "base", "primary": true }],
    });
    topology_dispatcher(t.path(), topology.to_string());
    let calls = license_api(t.path());
    let reg = reg.to_str().unwrap();

    let out = run_in(t.path(), &["license-gaps", "--registry", reg, "--scan"]);
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("app                      scanned -> ISC (auto)"), "{}", stdout(&out));
    let calls: Vec<_> = calls.try_iter().collect();
    let paths: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(paths, ["/license/v1/scan/begin", "/license/v1/scan/chunk", "/license/v1/scan/finish"]);
    assert!(calls[1].1.iter().any(|l| l.ends_with("app-1/a.c")), "{:?}", calls[1].1);

    let out = run_in(t.path(), &["license-gaps", "--registry", reg]);
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("1 covered, 0 scanned now, 0 gap(s)"), "{}", stdout(&out));
}

#[test]
fn malware_gaps_usage_errors() {
    usage_error(&["malware-gaps", "--bogus"], "unknown flag");
    usage_error(&["malware-gaps", "--registry"], "--registry needs a value");
    usage_error(&["malware-gaps", "--limit", "x"], "positive integer");
    usage_error(&["malware-gaps", "--registry-only", "--candidates-only"], "mutually");
    usage_error(&["malware-gaps"], "not enabled");
}

#[test]
fn malware_gaps_reports_then_scans_a_path_source() {
    let t = tempfile::tempdir().unwrap();
    init(t.path());
    malware_dir(t.path());
    let reg = registry(t.path(), &[("tiny", "path = \"src\"")]);
    let src = reg.join("recipes/tiny/src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("main.c"), "int main(void) { return 0; }\n").unwrap();
    let reg = reg.to_str().unwrap();

    let out = run_in(t.path(), &["malware-gaps", "--registry", reg, "--registry-only"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stdout(&out).contains("1 gap(s)"), "{}", stdout(&out));

    let out = run_in(t.path(), &["malware-gaps", "--registry", reg, "--registry-only", "--scan"]);
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("1 scanned"), "{}", stdout(&out));

    let out = run_in(t.path(), &["malware-gaps", "--registry", reg, "--registry-only"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("1 covered"), "{}", stdout(&out));
}
