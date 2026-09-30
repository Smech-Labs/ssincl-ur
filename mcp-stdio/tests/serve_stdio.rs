use std::io::Write;
use std::process::{Command, Stdio};

use mcp_stdio::{serve_stdio, success_response};
use serde_json::{Value, json};

const CHILD_ENV: &str = "MCP_STDIO_SERVE_STDIO_CHILD";

fn main() {
    if std::env::var_os(CHILD_ENV).is_some() {
        serve_stdio(|req| Some(success_response(&req.id?, json!({ "echo": req.method })))).unwrap();
        return;
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(CHILD_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"id\":1,\"method\":\"ping\"}\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout:?}");
    let v: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(v["id"], 1);
    assert_eq!(v["result"]["echo"], "ping");
    println!("serve_stdio: ok");
}
