use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use opinion_llm::{Backend, Llm};
use serde_json::json;

/// A stand-in model command: a shell script in its own temp dir that
/// keeps its argv and stdin beside itself.
fn fake(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > {d}/argv\ncat > {d}/stdin\n{body}\n",
        d = dir.display()
    );
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_string()
}

/// A stand-in that never reads its stdin.
fn deaf(dir: &Path, body: &str) -> String {
    let path = dir.join("model");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_string()
}

fn llm(backend: Backend, cmd: String, model: Option<&str>, secs: u64) -> Llm {
    Llm { backend, cmd: Some(cmd), model: model.map(String::from), timeout: Duration::from_secs(secs) }
}

/// `ask`, retried past ETXTBSY: a sibling test forking while a fake
/// script was still open for writing holds it busy for a moment.
fn ask(l: &Llm, system: &str, schema: &str, prompt: &str) -> Result<opinion_llm::Reply, String> {
    for _ in 0..50 {
        match l.ask(system, schema, prompt) {
            Err(e) if e.contains("Text file busy") => std::thread::sleep(Duration::from_millis(20)),
            other => return other,
        }
    }
    panic!("{:?} stayed busy", l.cmd)
}

fn read(dir: &Path, f: &str) -> String {
    std::fs::read_to_string(dir.join(f)).unwrap()
}

#[test]
fn claude_runs_tool_less_and_reads_the_prompt_on_stdin() {
    let tmp = tempfile::tempdir().unwrap();
    let claude = fake(
        tmp.path(),
        "claude",
        r#"echo '{"is_error":false,"modelUsage":{"m-1":{"outputTokens":9}},"structured_output":{"opinions":[]}}'"#,
    );
    let r = ask(&llm(Backend::Claude, claude, Some("m-1"), 30), "SYS", "{}", "the prompt").unwrap();
    assert_eq!((r.model.as_str(), r.output.clone()), ("m-1", json!({ "opinions": [] })));
    let argv: Vec<String> = read(tmp.path(), "argv").lines().map(String::from).collect();
    for want in ["-p", "--no-session-persistence", "--strict-mcp-config", "SYS", "--json-schema"] {
        assert!(argv.iter().any(|a| a == want), "{want} missing from {argv:?}");
    }
    let tools = argv.iter().position(|a| a == "--tools").unwrap();
    assert_eq!(argv[tools + 1], "", "tools must be the empty list");
    assert_eq!(argv[argv.iter().position(|a| a == "--model").unwrap() + 1], "m-1");
    assert_eq!(read(tmp.path(), "stdin"), "the prompt");
}

#[test]
fn exec_gets_system_schema_and_prompt_on_stdin_and_its_model_is_the_one_asked_for() {
    let tmp = tempfile::tempdir().unwrap();
    let cmd = fake(tmp.path(), "model", "printf 'Here:\\n```json\\n{\"opinions\": [1]}\\n```\\n'");
    let r = ask(&llm(Backend::Exec, format!("{cmd} run {{model}}"), Some("qwen3"), 30), "SYS", "{\"type\":\"object\"}", "the prompt")
        .unwrap();
    assert_eq!((r.model.as_str(), r.output, r.cost_usd), ("qwen3", json!({ "opinions": [1] }), None));
    assert_eq!(read(tmp.path(), "argv"), "run\nqwen3\n");
    let stdin = read(tmp.path(), "stdin");
    let (sys, schema, prompt) =
        (stdin.find("SYS").unwrap(), stdin.find("{\"type\":\"object\"}").unwrap(), stdin.find("the prompt").unwrap());
    assert!(sys < schema && schema < prompt, "{stdin}");

    let bare = ask(&llm(Backend::Exec, format!("{cmd} --api-key sk-secret"), None, 30), "S", "{}", "p").unwrap();
    assert_eq!(bare.model, "model", "with no --model only the program's name is credited");
}

#[test]
fn a_failed_run_garbage_and_silence_are_errors() {
    for (body, want) in [
        ("echo 'not logged in' >&2\nexit 1", "not logged in"),
        ("echo 'hello there'", "no JSON object"),
        ("exit 3", "exited"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let cmd = fake(tmp.path(), "model", body);
        // Larger than a pipe buffer, so a command that never reads it
        // fails the write rather than deadlocking it.
        let e = ask(&llm(Backend::Exec, cmd, None, 30), "S", "{}", &"x".repeat(1 << 20)).unwrap_err();
        assert!(e.contains(want), "{body}: {e}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let claude = fake(tmp.path(), "claude", "echo 'hello there'");
    let e = ask(&llm(Backend::Claude, claude, None, 30), "S", "{}", "p").unwrap_err();
    assert!(e.contains("not JSON"), "{e}");
}

#[test]
fn a_run_that_outlives_its_timeout_is_killed() {
    let tmp = tempfile::tempdir().unwrap();
    let pidfile = tmp.path().join("pid");
    let cmd = fake(tmp.path(), "model", &format!("echo $$ > {}\nexec sleep 60", pidfile.display()));
    let t = std::time::Instant::now();
    let e = ask(&llm(Backend::Exec, cmd, None, 1), "S", "{}", "p").unwrap_err();
    assert!(e.contains("timed out after 1s"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(10));
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists(), "pid {pid} survived");
}

#[test]
fn a_missing_command_says_which() {
    let e = ask(&llm(Backend::Exec, "/nonexistent/model-cli".into(), None, 5), "S", "{}", "p").unwrap_err();
    assert!(e.contains("spawn /nonexistent/model-cli"), "{e}");
}

#[test]
fn a_run_that_never_reads_a_large_prompt_still_times_out() {
    let tmp = tempfile::tempdir().unwrap();
    let pidfile = tmp.path().join("pid");
    let cmd = deaf(tmp.path(), &format!("echo $$ > {}\nexec sleep 60", pidfile.display()));
    let t = std::time::Instant::now();
    let e = ask(&llm(Backend::Exec, cmd, None, 1), "S", "{}", &"x".repeat(1 << 20)).unwrap_err();
    assert!(e.contains("timed out after 1s"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(10));
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists(), "pid {pid} survived");
}

#[test]
fn an_answer_to_a_prompt_it_never_read_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let cmd = deaf(tmp.path(), "echo '{\"opinions\": []}'");
    let e = ask(&llm(Backend::Exec, cmd, None, 30), "S", "{}", &"x".repeat(1 << 20)).unwrap_err();
    assert!(e.contains("write prompt"), "{e}");
}

#[test]
fn a_run_starts_in_a_private_empty_directory_that_is_removed_after() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().display();
    let cmd = fake(tmp.path(), "model", &format!("pwd > {d}/cwd\nls -A > {d}/ls\nstat -c %a . > {d}/mode\necho '{{}}'"));
    ask(&llm(Backend::Exec, cmd, None, 30), "S", "{}", "p").unwrap();
    let cwd = read(tmp.path(), "cwd");
    let cwd = Path::new(cwd.trim());
    assert_ne!(cwd, std::env::temp_dir(), "ran in the shared temp dir");
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
        assert_eq!(cwd.parent(), Some(Path::new(&rt)), "not under the runtime dir");
    }
    assert_eq!(read(tmp.path(), "ls"), "", "run dir was not empty");
    assert_eq!(read(tmp.path(), "mode").trim(), "700");
    assert!(!cwd.exists(), "{} left behind", cwd.display());
}

#[test]
fn a_flood_of_output_is_capped() {
    let tmp = tempfile::tempdir().unwrap();
    let cmd = fake(tmp.path(), "model", "head -c 20000000 /dev/zero");
    let e = ask(&llm(Backend::Exec, cmd, None, 30), "S", "{}", "p").unwrap_err();
    assert!(e.contains("more than 16 MiB"), "{e}");

    let tmp = tempfile::tempdir().unwrap();
    let cmd = fake(tmp.path(), "model", "head -c 100000 /dev/zero | tr '\\0' x >&2\nexit 1");
    let e = ask(&llm(Backend::Exec, cmd, None, 30), "S", "{}", "p").unwrap_err();
    assert!(e.contains("xxxx") && e.len() < 4096 + 200, "{} bytes", e.len());
}

#[test]
fn a_grandchild_holding_the_output_open_cannot_outlast_the_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let cmd = fake(tmp.path(), "model", "sleep 30 &\necho '{}'");
    let t = std::time::Instant::now();
    let e = ask(&llm(Backend::Exec, cmd, None, 1), "S", "{}", "p").unwrap_err();
    assert!(e.contains("timed out after 1s"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[test]
fn a_claude_error_envelope_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let claude = fake(tmp.path(), "claude", r#"echo '{"is_error":true,"result":"rate limited"}'"#);
    let e = ask(&llm(Backend::Claude, claude, None, 30), "S", "{}", "p").unwrap_err();
    assert!(e.contains("claude reported an error") && e.contains("rate limited"), "{e}");
}
