//! The license-opinion binary end to end against stub designer-api and
//! license-api sockets and a stand-in model command, both as `claude`
//! and as a plain `exec` command. One test function: the fake is a
//! script, and a concurrent fork while it is open for writing would make
//! its exec fail with ETXTBSY.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

/// Answers each request with the first reply whose path prefix matches,
/// recording (method, path, body).
fn stub(socket: PathBuf, replies: Vec<(&'static str, Value)>) -> Seen {
    let listener = UnixListener::bind(&socket).unwrap();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).ok();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).ok();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let reply = replies
                .iter()
                .find(|(p, _)| path.starts_with(p))
                .map(|(_, v)| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            log.lock().unwrap().push((method, path, serde_json::from_slice(&body).unwrap_or(Value::Null)));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                reply.len()
            );
            stream.write_all(head.as_bytes()).ok();
            stream.write_all(reply.as_bytes()).ok();
        }
    });
    seen
}

struct Rig {
    dir: tempfile::TempDir,
    license: Seen,
}

fn rig() -> Rig {
    let dir = tempfile::Builder::new().prefix("lop").tempdir_in("/tmp").unwrap();
    std::fs::write(dir.path().join("tok"), "v4.public.stub\n").unwrap();
    std::fs::set_permissions(dir.path().join("tok"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    stub(
        dir.path().join("designer.sock"),
        vec![(
            "/designer/v1/license-scans",
            json!({ "license_scans": [
                { "recipe": "frob", "scan_id": "S1", "status": "needs_review", "attached_at": "2026-09-01" }
            ]}),
        )],
    );
    let license = stub(
        dir.path().join("license.sock"),
        vec![
            ("/license/v1/scans/S1", json!({ "unknowns": [
                { "id": "U1", "label": "p/a.c", "occurrences": 1, "resolved_at": null, "opinion": null,
                  "snippet": "/* licensed under the Frobnitz License */" },
                { "id": "U2", "label": "p/b.c", "occurrences": 1, "resolved_at": null, "opinion": null,
                  "snippet": "/* This file is in the public domain. */" }
            ]})),
            ("/license/v1/reference/rank", json!({ "candidates": [
                { "spdx": "MIT", "score": 0.4 },
                { "spdx": "Classpath-exception-2.0", "score": 0.9, "exception": true }
            ]})),
        ],
    );
    Rig { dir, license }
}

fn fake_claude(dir: &Path, reply: &str) -> String {
    let path = dir.join("claude");
    std::fs::write(&path, format!("#!/bin/sh\ncat > {}/prompt\nprintf '%s' '{reply}'\n", dir.display()))
        .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_string()
}

/// A model command answering its nth call with `replies[n - 1]`.
fn fake_sequence(dir: &Path, replies: &[&str]) -> String {
    for (n, r) in replies.iter().enumerate() {
        std::fs::write(dir.join(format!("reply{}", n + 1)), r).unwrap();
    }
    let d = dir.display();
    let path = dir.join("model");
    std::fs::write(
        &path,
        format!("#!/bin/sh\nn=$(($(cat {d}/n 2>/dev/null || echo 0) + 1))\necho $n > {d}/n\ncat > {d}/prompt$n\ncat {d}/reply$n\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_string()
}

fn run(r: &Rig, claude: &str, extra: &[&str]) -> (i32, String, String) {
    let d = r.dir.path();
    let tok = d.join("tok");
    let out = Command::new(env!("CARGO_BIN_EXE_smech-license-opinion"))
        .arg("run")
        .args(["--socket", d.join("license.sock").to_str().unwrap()])
        .args(["--token-file", tok.to_str().unwrap()])
        .args(["--designer-socket", d.join("designer.sock").to_str().unwrap()])
        .args(["--designer-token-file", tok.to_str().unwrap()])
        .args(["--llm-cmd", claude, "--timeout", "30"])
        .env_remove("UR_LLM")
        .env_remove("UR_LLM_MODEL")
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn opinions_filed(r: &Rig) -> Vec<(String, Value)> {
    r.license
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, p, _)| m == "POST" && p.ends_with("/opinion"))
        .map(|(_, p, b)| (p.clone(), b.clone()))
        .collect()
}

#[test]
fn license_opinion_files_answers_and_spends_nothing_on_a_dry_run() {
    let claude_dir = tempfile::Builder::new().prefix("lopc").tempdir_in("/tmp").unwrap();
    let good = fake_claude(
        claude_dir.path(),
        r#"{"is_error":false,"modelUsage":{"m-1":{"outputTokens":9}},"structured_output":{"opinions":[{"item":1,"spdx":"MIT","confidence":0.8,"rationale":"reads as MIT"},{"item":2,"spdx":null,"confidence":0.9,"rationale":"public domain dedication"}]}}"#,
    );

    let dry = rig();
    let (code, out, err) = run(&dry, &good, &["--dry-run"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("=== item 1 ==="), "{out}");
    assert!(out.contains("reference candidates: MIT 0.40"), "{out}");
    assert!(!out.contains("Classpath"), "{out}");
    assert!(opinions_filed(&dry).is_empty());
    assert!(!claude_dir.path().join("prompt").exists(), "a dry run must not ask");

    let live = rig();
    let (code, _out, err) = run(&live, &good, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("filed 2, failed 0"), "{err}");
    let filed = opinions_filed(&live);
    assert_eq!(filed.len(), 2, "{filed:?}");
    assert_eq!(filed[0].0, "/license/v1/unknowns/U1/opinion");
    assert_eq!(filed[0].1["spdx"], "MIT");
    assert_eq!(filed[0].1["model"], "m-1");
    assert!(filed[1].1["spdx"].is_null());
    let prompt = std::fs::read_to_string(claude_dir.path().join("prompt")).unwrap();
    assert!(prompt.contains("Frobnitz"), "{prompt}");

    let garbage_dir = tempfile::Builder::new().prefix("lopg").tempdir_in("/tmp").unwrap();
    let garbage = fake_claude(garbage_dir.path(), "not json at all");
    let broken = rig();
    let (code, _out, err) = run(&broken, &garbage, &[]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("filed 0, failed 2"), "{err}");
    assert!(err.contains("no opinion could be filed"), "{err}");
    assert!(opinions_filed(&broken).is_empty());

    // Any model command: the answer in prose around a fenced block, the
    // system prompt and schema on stdin with the items, and the model
    // credited as the one asked for.
    let exec_dir = tempfile::Builder::new().prefix("lope").tempdir_in("/tmp").unwrap();
    let plain = fake_claude(
        exec_dir.path(),
        "Here you go:\n```json\n{\"opinions\":[{\"item\":1,\"spdx\":\"MIT\",\"confidence\":0.7,\"rationale\":\"MIT text\"}]}\n```\n",
    );
    let exec = rig();
    let (code, _out, err) = run(&exec, &plain, &["--llm", "exec", "--model", "qwen3", "--batch", "1", "--max", "1"]);
    assert_eq!(code, 0, "{err}");
    let filed = opinions_filed(&exec);
    assert_eq!(filed.len(), 1, "{filed:?}");
    assert_eq!((filed[0].1["spdx"].as_str(), filed[0].1["model"].as_str()), (Some("MIT"), Some("qwen3")));
    let prompt = std::fs::read_to_string(exec_dir.path().join("prompt")).unwrap();
    assert!(prompt.contains("JSON schema") && prompt.contains("\"opinions\"") && prompt.contains("Frobnitz"), "{prompt}");

    // A refused id is asked again alone, and the retry's item 1 is filed
    // against the item it stands for, not the batch's first.
    let remap_dir = tempfile::Builder::new().prefix("lopr").tempdir_in("/tmp").unwrap();
    let remap = fake_sequence(remap_dir.path(), &[
        r#"{"opinions":[{"item":1,"spdx":"MIT","confidence":0.8,"rationale":"a"},{"item":2,"spdx":"Frobnitz-1.0","confidence":0.6,"rationale":"b"}]}"#,
        r#"{"opinions":[{"item":1,"spdx":"0BSD","confidence":0.7,"rationale":"c"}]}"#,
    ]);
    let retried = rig();
    let (code, _out, err) = run(&retried, &remap, &["--llm", "exec", "--model", "m"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("filed 2, failed 0"), "{err}");
    let filed: Vec<_> = opinions_filed(&retried).into_iter().map(|(p, b)| (p, b["spdx"].clone())).collect();
    assert_eq!(filed, [
        ("/license/v1/unknowns/U1/opinion".to_string(), json!("MIT")),
        ("/license/v1/unknowns/U2/opinion".to_string(), json!("0BSD")),
    ]);
    let again = std::fs::read_to_string(remap_dir.path().join("prompt2")).unwrap();
    assert!(again.contains("item 1 was refused: `Frobnitz-1.0`") && again.contains("public domain"), "{again}");
    assert!(!again.contains("Frobnitz License"), "{again}");

    let twice_dir = tempfile::Builder::new().prefix("lopt").tempdir_in("/tmp").unwrap();
    let twice = fake_sequence(twice_dir.path(), &[
        r#"{"opinions":[{"item":1,"spdx":"Frobnitz-1.0","confidence":0.8,"rationale":"a"},{"item":2,"spdx":"MIT","confidence":0.6,"rationale":"b"}]}"#,
        r#"{"opinions":[{"item":1,"spdx":"Frobnitz-2.0","confidence":0.7,"rationale":"c"}]}"#,
    ]);
    let stubborn = rig();
    let (code, _out, err) = run(&stubborn, &twice, &["--llm", "exec", "--model", "m"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("p/a.c: refused twice: `Frobnitz-2.0`"), "{err}");
    assert!(err.contains("filed 1, failed 1"), "{err}");
    let filed = opinions_filed(&stubborn);
    assert_eq!(filed.len(), 1, "{filed:?}");
    assert_eq!((filed[0].0.as_str(), filed[0].1["spdx"].as_str()), ("/license/v1/unknowns/U2/opinion", Some("MIT")));

    // A newer scan with many unknowns neither holds the whole run nor
    // goes ahead of an older scan a pending proposal is waiting on.
    let fair = tempfile::Builder::new().prefix("lopf").tempdir_in("/tmp").unwrap();
    let d = fair.path();
    std::fs::write(d.join("tok"), "v4.public.stub\n").unwrap();
    std::fs::set_permissions(d.join("tok"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let designer = stub(d.join("designer.sock"), vec![
        ("/designer/v1/proposals", json!({ "proposals": [{ "id": "P1", "target_name": "frob" }] })),
        ("/designer/v1/license-scans", json!({ "license_scans": [
            { "recipe": "frob", "scan_id": "S1", "status": "needs_review", "attached_at": "2026-09-01" },
            { "recipe": "huge", "scan_id": "S2", "status": "needs_review", "attached_at": "2026-09-02" },
            { "recipe": "idle", "scan_id": "S3", "status": "needs_review", "attached_at": "2026-09-03" }
        ]})),
    ]);
    let huge: Vec<Value> = (0..5)
        .map(|n| json!({ "id": format!("H{n}"), "label": format!("h/f{n}.c"), "occurrences": 1,
            "resolved_at": null, "opinion": null,
            "snippet": format!("/* huge {n}: licensed under the Frobnitz License */") }))
        .collect();
    stub(d.join("license.sock"), vec![
        ("/license/v1/scans/S1", json!({ "unknowns": [
            { "id": "U1", "label": "p/a.c", "occurrences": 1, "resolved_at": null, "opinion": null,
              "snippet": "/* licensed under the Frobnitz License */" }
        ]})),
        ("/license/v1/scans/S2", json!({ "unknowns": huge })),
        ("/license/v1/scans/S3", json!({ "unknowns": [
            { "id": "I1", "label": "i/a.c", "occurrences": 1, "resolved_at": null, "opinion": null,
              "snippet": "/* idle: licensed under the Frobnitz License */" }
        ]})),
    ]);
    let tok = d.join("tok");
    let out = Command::new(env!("CARGO_BIN_EXE_smech-license-opinion"))
        .arg("run")
        .args(["--socket", d.join("license.sock").to_str().unwrap()])
        .args(["--token-file", tok.to_str().unwrap()])
        .args(["--designer-socket", d.join("designer.sock").to_str().unwrap()])
        .args(["--designer-token-file", tok.to_str().unwrap()])
        .args(["--dry-run", "--max", "4", "--batch", "10"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let prompt = String::from_utf8_lossy(&out.stdout);
    let order: Vec<&str> = prompt.lines().filter_map(|l| l.strip_prefix("files: 1 (")?.strip_suffix(')')).collect();
    assert_eq!(order, ["p/a.c", "i/a.c", "h/f0.c", "h/f1.c"], "{prompt}");
    assert!(designer.lock().unwrap().iter().any(|(_, p, _)| p.starts_with("/designer/v1/proposals?state=pending")));

    for (args, want) in [(&["--version"][..], 0), (&["help"][..], 0), (&[][..], 0), (&["frob"][..], 2)] {
        let out = Command::new(env!("CARGO_BIN_EXE_smech-license-opinion")).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(want), "{args:?}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_smech-license-opinion")).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("license-opinion "));
}
