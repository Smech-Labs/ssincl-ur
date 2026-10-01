//! McpHandoff end-to-end through a real spawned child process,
//! offline: a shell script plays designer-mcp (canned initialize +
//! candidate_submit responses, captures the tools/call request line
//! to a file for argument assertions). The watcher side -- spawn,
//! handshake, tool call, receipt parse, EOF shutdown -- is all real.

use std::path::PathBuf;

use tempfile::tempdir;
use upstream_watcher::handoff::{CandidateSubmission, DesignerHandoff, McpHandoff};

const INIT_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"fake-designer-mcp","version":"0"},"capabilities":{"tools":{}}}}"#;

fn submission(dir: PathBuf) -> CandidateSubmission {
    CandidateSubmission {
        closure: "upstream-bumps".into(),
        name: "widget".into(),
        recipe_dir: dir,
        upstream: "https://example.org/widget/releases".into(),
        origin: "upstream-watcher".into(),
        cause: None,
    }
}

fn cve_submission(dir: PathBuf) -> CandidateSubmission {
    CandidateSubmission {
        cause: Some("CVE-2026-0001,CVE-2026-0134 [KEV]".into()),
        origin: "cve-watcher".into(),
        ..submission(dir)
    }
}

/// Build the fake server script with the capture path and canned
/// tools/call response baked in (no env vars: tests run in
/// parallel inside one process).
fn fake_handoff(capture: &std::path::Path, response: &str) -> McpHandoff {
    let script = [
        "read -r init\n",
        "printf '%s\\n' '",
        INIT_RESPONSE,
        "'\n",
        "read -r initialized\n",
        "read -r call\n",
        "printf '%s\\n' \"$call\" > '",
        &capture.display().to_string(),
        "'\n",
        "printf '%s\\n' '",
        response,
        "'\n",
    ]
    .concat();
    McpHandoff::new(vec!["sh".into(), "-c".into(), script]).unwrap()
}

#[test]
fn submits_and_parses_receipt_through_real_child_process() {
    let tmp = tempdir().unwrap();
    let capture = tmp.path().join("call.json");
    let h = fake_handoff(
        &capture,
        r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"target_id\":\"01TGT\",\"candidate_dir\":\"/data/designer/candidates/widget/01C\",\"deduped\":false,\"reopened\":true}"}],"isError":false}}"#,
    );
    let receipt = h
        .submit(&submission(tmp.path().join("work/widget")))
        .unwrap();
    assert_eq!(receipt.target_id, "01TGT");
    assert_eq!(
        receipt.candidate_dir,
        "/data/designer/candidates/widget/01C"
    );
    assert!(!receipt.deduped);
    assert!(receipt.reopened);

    // The tools/call request carried our arguments.
    let call = std::fs::read_to_string(&capture).unwrap();
    let v: serde_json::Value = serde_json::from_str(call.trim()).unwrap();
    assert_eq!(v["method"], "tools/call");
    assert_eq!(v["params"]["name"], "candidate_submit");
    let args = &v["params"]["arguments"];
    assert_eq!(args["closure"], "upstream-bumps");
    assert_eq!(args["name"], "widget");
    assert_eq!(
        args["recipe_path"],
        tmp.path().join("work/widget").display().to_string()
    );
    assert_eq!(args["upstream"], "https://example.org/widget/releases");
    assert_eq!(args["origin"], "upstream-watcher");
    // A routine bump has nothing to add beyond its version vector.
    assert!(args["cause"].is_null(), "{args}");
}

/// A CVE-driven bump must reach the designer carrying both its origin
/// and the ids that justify it -- the designer prints them at the head
/// of the promotion rationale and cannot reconstruct them otherwise.
#[test]
fn cve_bump_carries_origin_and_cve_ids() {
    let tmp = tempdir().unwrap();
    let capture = tmp.path().join("call.json");
    let h = fake_handoff(
        &capture,
        r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"target_id\":\"01TGT\",\"candidate_dir\":\"/d/c\",\"deduped\":false,\"reopened\":false}"}],"isError":false}}"#,
    );
    h.submit(&cve_submission(tmp.path().join("work/widget")))
        .unwrap();
    let call = std::fs::read_to_string(&capture).unwrap();
    let v: serde_json::Value = serde_json::from_str(call.trim()).unwrap();
    let args = &v["params"]["arguments"];
    assert_eq!(args["origin"], "cve-watcher");
    assert_eq!(args["cause"], "CVE-2026-0001,CVE-2026-0134 [KEV]");
}

#[test]
fn tool_error_surfaces_as_handoff_error_with_message() {
    let tmp = tempdir().unwrap();
    let h = fake_handoff(
        &tmp.path().join("call.json"),
        r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"candidate_submit: /x/recipe.toml not found"}],"isError":true}}"#,
    );
    let err = h.submit(&submission(tmp.path().to_path_buf())).unwrap_err();
    match err {
        upstream_watcher::Error::Handoff { message } => {
            assert!(message.contains("recipe.toml not found"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

fn tool_text(text: &str, is_error: bool) -> String {
    let content = serde_json::json!({"content": [{"type": "text", "text": text}], "isError": is_error});
    serde_json::json!({"jsonrpc": "2.0", "id": 2, "result": content}).to_string()
}

fn handoff_message(err: upstream_watcher::Error) -> String {
    match err {
        upstream_watcher::Error::Handoff { message } => message,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_child_that_exits_before_answering_is_a_handoff_error() {
    let tmp = tempdir().unwrap();
    let h = McpHandoff::new(vec!["sh".into(), "-c".into(), "exit 1".into()]).unwrap();
    let m = handoff_message(h.submit(&submission(tmp.path().to_path_buf())).unwrap_err());
    assert!(m.contains("initialize"), "{m}");
}

#[test]
fn garbage_on_stdout_is_a_handoff_error() {
    let tmp = tempdir().unwrap();
    let h = McpHandoff::new(vec!["sh".into(), "-c".into(), "read -r x; echo 'not json'".into()]).unwrap();
    let m = handoff_message(h.submit(&submission(tmp.path().to_path_buf())).unwrap_err());
    assert!(m.contains("initialize"), "{m}");
}

#[test]
fn a_receipt_missing_fields_is_a_handoff_error() {
    let tmp = tempdir().unwrap();
    let h = fake_handoff(&tmp.path().join("call.json"), &tool_text(r#"{"target_id":"01T"}"#, false));
    let m = handoff_message(h.submit(&submission(tmp.path().to_path_buf())).unwrap_err());
    assert!(m.contains("candidate_dir"), "{m}");
}

#[test]
fn target_info_reads_the_state_through_the_child() {
    let tmp = tempdir().unwrap();
    let capture = tmp.path().join("call.json");
    let h = fake_handoff(&capture, &tool_text(r#"{"state":"proposed"}"#, false));
    let info = h.target_info("01TGT").unwrap().unwrap();
    assert_eq!(info.state, "proposed");
    assert_eq!(info.release, None);
    let v: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&capture).unwrap().trim()).unwrap();
    assert_eq!(v["params"]["name"], "target_inspect");
    assert_eq!(v["params"]["arguments"]["id"], "01TGT");
}

#[test]
fn resume_treats_an_already_running_closure_as_done() {
    let tmp = tempdir().unwrap();
    let h = fake_handoff(
        &tmp.path().join("call.json"),
        &tool_text(r#"closure "c" not found or not in ["paused"]"#, true),
    );
    h.resume_closure("c").unwrap();
    let h = fake_handoff(&tmp.path().join("call2.json"), &tool_text("database is locked", true));
    let m = handoff_message(h.resume_closure("c").unwrap_err());
    assert!(m.contains("database is locked"), "{m}");
}
