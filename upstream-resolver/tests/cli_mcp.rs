//! Drive the `upstream-resolver-mcp` binary over stdio end-to-end.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

#[test]
fn mcp_binary_serves_initialize_then_suggest() {
    let tmp = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_upstream-resolver-mcp"))
        .arg("serve")
        .arg("--root")
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize"}}"#).unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"suggest_urls","arguments":{{"name":"tar","version":"1.35","ecosystem":"gnu"}}}}}}"#
        )
        .unwrap();
        // Drop closes stdin -> serve_stdio sees EOF and exits.
    }

    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut lines = text.lines();

    let r1: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(r1["result"]["serverInfo"]["name"], "upstream-resolver-mcp");

    let r2: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 4);

    let r3: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let body = r3["result"]["content"][0]["text"].as_str().unwrap();
    assert!(body.contains("ftp.gnu.org/gnu/tar/tar-1.35.tar.xz"));
}

#[test]
fn mcp_binary_version_subcommand() {
    let out = Command::new(env!("CARGO_BIN_EXE_upstream-resolver-mcp"))
        .arg("version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.starts_with("upstream-resolver-mcp "));
}
