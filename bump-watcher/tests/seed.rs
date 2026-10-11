//! The real designer-mcp client end to end through a spawned child, offline:
//! a shell script plays designer-mcp, answers one tools/call with a canned
//! reply and captures the request line for argument assertions.

use std::path::Path;

use bump_watcher::seed::{Designer, RedoReceipt};
use bump_watcher::watch::Seeder;
use serde_json::Value;

const INIT_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"fake-designer-mcp","version":"0"},"capabilities":{"tools":{}}}}"#;

fn reply(text: &str, is_error: bool) -> String {
    let result = serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    });
    serde_json::json!({ "jsonrpc": "2.0", "id": 2, "result": result }).to_string()
}

fn fake(capture: &Path, response: &str) -> Designer {
    let script = format!(
        "read -r init\nprintf '%s\\n' '{INIT_RESPONSE}'\nread -r initialized\nread -r call\n\
         printf '%s\\n' \"$call\" > '{}'\nprintf '%s\\n' '{response}'\n",
        capture.display()
    );
    Designer::new(vec!["sh".into(), "-c".into(), script]).unwrap()
}

fn call(capture: &Path) -> Value {
    let v: Value = serde_json::from_str(std::fs::read_to_string(capture).unwrap().trim()).unwrap();
    assert_eq!(v["method"], "tools/call");
    v["params"].clone()
}

#[test]
fn ensure_closure_creates_an_active_closure_in_the_registry() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let d = fake(&cap, &reply(r#"{"closure":{"name":"base-bumps","state":"active"}}"#, false));
    assert_eq!(d.ensure_closure("base-bumps", Some("base"), "why").unwrap(), None);
    let p = call(&cap);
    assert_eq!(p["name"], "closure_create");
    assert_eq!(p["arguments"]["name"], "base-bumps");
    assert_eq!(p["arguments"]["paused"], false);
    assert_eq!(p["arguments"]["registry"], "base");
    assert_eq!(p["arguments"]["note"], "why");
}

#[test]
fn ensure_closure_without_a_registry_omits_the_key() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    fake(&cap, &reply("{}", false)).ensure_closure("x-bumps", None, "n").unwrap();
    assert!(call(&cap)["arguments"].get("registry").is_none());
}

#[test]
fn ensure_closure_accepts_already_exists_and_propagates_other_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let exists = "closure \"base-bumps\" already exists; abandon it first to recreate";
    let d = fake(&cap, &reply(exists, true));
    assert_eq!(d.ensure_closure("base-bumps", Some("base"), "n").unwrap(), None, "status unknown");

    let e = fake(&cap, &reply("unknown registry \"nope\"", true))
        .ensure_closure("base-bumps", Some("nope"), "n")
        .unwrap_err();
    assert!(e.starts_with("closure_create: ") && e.contains("unknown registry"), "{e}");
}

fn per_tool(create: &str, status: &str) -> Designer {
    let script = format!(
        "read -r init\nprintf '%s\\n' '{INIT_RESPONSE}'\nread -r initialized\nread -r call\n\
         case \"$call\" in *closure_create*) printf '%s\\n' '{create}';; \
         *) printf '%s\\n' '{status}';; esac\n"
    );
    Designer::new(vec!["sh".into(), "-c".into(), script]).unwrap()
}

#[test]
fn an_existing_closure_that_is_not_active_yields_a_note() {
    let exists = reply("closure \"base-bumps\" already exists; abandon it first to recreate", true);
    let paused = per_tool(&exists, &reply(r#"{"name":"base-bumps","state":"paused"}"#, false));
    let note = paused.ensure_closure("base-bumps", Some("base"), "n").unwrap().unwrap();
    assert!(note.contains("base-bumps is paused"), "{note}");

    let active = per_tool(&exists, &reply(r#"{"name":"base-bumps","state":"active"}"#, false));
    assert_eq!(active.ensure_closure("base-bumps", Some("base"), "n").unwrap(), None);
}

#[test]
fn the_seeder_seam_forwards_the_closure_note_and_target_state() {
    let exists = reply("closure \"base-bumps\" already exists; abandon it first to recreate", true);
    let paused = per_tool(&exists, &reply(r#"{"name":"base-bumps","state":"paused"}"#, false));
    let seeder: &dyn Seeder = &paused;
    let note = seeder.ensure_closure("base-bumps", Some("base"), "n").unwrap().unwrap();
    assert!(note.contains("base-bumps is paused"), "{note}");

    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let d = fake(&cap, &reply(r#"{"id":"01T","state":"blocked"}"#, false));
    let seeder: &dyn Seeder = &d;
    assert_eq!(seeder.target_state("01T").unwrap().as_deref(), Some("blocked"));
}

#[test]
fn target_state_reads_the_state_field_and_errors_without_one() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let d = fake(&cap, &reply(r#"{"id":"01T","state":"blocked"}"#, false));
    assert_eq!(d.target_state("01T").unwrap(), "blocked");
    let p = call(&cap);
    assert_eq!(p["name"], "target_inspect");
    assert_eq!(p["arguments"]["id"], "01T");

    let e = fake(&cap, &reply(r#"{"id":"01T"}"#, false)).target_state("01T").unwrap_err();
    assert!(e.contains("no state in reply"), "{e}");
}

#[test]
fn redo_files_an_abi_attributed_rebuild_and_parses_the_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let d = fake(
        &cap,
        &reply(r#"{"target_id":"01TGT","release_bumped_to":10,"reopened":true}"#, false),
    );
    let r = d.redo("gnutls", "base", "base-bumps", "libhogweed.so.6 -> libhogweed.so.7 from nettle").unwrap();
    assert_eq!(
        r,
        RedoReceipt { target_id: "01TGT".into(), release_bumped_to: Some(10), reopened: true }
    );
    let p = call(&cap);
    assert_eq!(p["name"], "redo");
    let a = &p["arguments"];
    assert_eq!((a["name"].as_str(), a["registry"].as_str()), (Some("gnutls"), Some("base")));
    assert_eq!(a["closure"], "base-bumps");
    assert_eq!(a["origin"], "abi");
    assert_eq!(a["cause"], "libhogweed.so.6 -> libhogweed.so.7 from nettle");
}

#[test]
fn redo_tolerates_a_sparse_or_out_of_range_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let r = fake(&cap, &reply(r#"{"release_bumped_to":4294967296}"#, false))
        .redo("gnutls", "base", "base-bumps", "c")
        .unwrap();
    assert_eq!(r, RedoReceipt { target_id: String::new(), release_bumped_to: None, reopened: false });
}

#[test]
fn a_tool_error_from_redo_is_an_err_naming_the_tool() {
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("call.json");
    let e = fake(&cap, &reply("recipe \"gnutls\" not in registry", true))
        .redo("gnutls", "base", "base-bumps", "c")
        .unwrap_err();
    assert!(e.starts_with("redo: ") && e.contains("not in registry"), "{e}");
}

#[test]
fn a_server_that_exits_before_answering_fails_initialize() {
    let d = Designer::new(vec!["sh".into(), "-c".into(), "exit 0".into()]).unwrap();
    let e = d.target_state("01T").unwrap_err();
    assert!(e.starts_with("initialize: "), "{e}");
}

#[test]
fn a_missing_binary_and_an_empty_command_are_errors() {
    let e = Designer::new(vec!["/nonexistent/designer-mcp".into()])
        .unwrap()
        .target_state("01T")
        .unwrap_err();
    assert!(e.starts_with("spawn \"/nonexistent/designer-mcp\""), "{e}");
    assert!(Designer::new(Vec::new()).unwrap_err().contains("empty"));
}

#[test]
fn a_server_that_never_answers_is_killed_at_the_deadline() {
    let d = Designer::new(vec!["sh".into(), "-c".into(), "read -r init\nread -r never\n".into()])
        .unwrap()
        .with_deadline(std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    let e = d.target_state("01T").unwrap_err();
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    assert!(e.starts_with("target_inspect: designer-mcp timed out after 0.2s"), "{e}");
}

#[test]
fn a_server_that_answers_but_never_exits_still_returns_its_answer() {
    let script = format!(
        "read -r init\nprintf '%s\\n' '{INIT_RESPONSE}'\nread -r initialized\nread -r call\n\
         printf '%s\\n' '{}'\nwhile :; do read -r x || sleep 1; done\n",
        reply(r#"{"state":"building"}"#, false)
    );
    let d = Designer::new(vec!["sh".into(), "-c".into(), script])
        .unwrap()
        .with_deadline(std::time::Duration::from_millis(200));
    assert_eq!(d.target_state("01T").unwrap(), "building");
}
