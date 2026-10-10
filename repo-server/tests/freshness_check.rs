//! contrib/vps/repo-freshness-check, run as the mirror host runs it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("contrib/vps/repo-freshness-check")
}

fn repo_with(dir: &Path, name: &str, expires: Option<&str>) -> PathBuf {
    let repo = dir.join(name);
    std::fs::create_dir_all(repo.join("metadata")).unwrap();
    if let Some(e) = expires {
        let json = format!(r#"{{"signed":{{"_type":"timestamp","expires":"{e}","meta":{{}},"spec_version":"1.0.30","version":9}},"signatures":[]}}"#);
        std::fs::write(repo.join("metadata/timestamp.json"), json).unwrap();
    }
    repo
}

fn in_hours(h: i64) -> String {
    let now = SystemTime::now();
    let t = if h >= 0 { now + Duration::from_secs(h as u64 * 3600) } else { now - Duration::from_secs((-h) as u64 * 3600) };
    pkg_tuf::format_expires(t)
}

fn run(state: &Path, repos: &[&Path], extra: &[(&str, &str)]) -> (i32, String) {
    let list: Vec<&str> = repos.iter().map(|p| p.to_str().unwrap()).collect();
    let mut cmd = Command::new("sh");
    cmd.arg(script())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("REPOS", list.join(" "))
        .env("STATE_DIR", state);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap(), text)
}

#[test]
fn fresh_repos_are_quiet() {
    let dir = tempfile::tempdir().unwrap();
    let a = repo_with(dir.path(), "Base", Some(&in_hours(96)));
    let b = repo_with(dir.path(), "Common", Some(&in_hours(96)));
    let (code, out) = run(&dir.path().join("state"), &[&a, &b], &[]);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("ALERT"), "{out}");
}

#[test]
fn stale_expired_and_unreadable_repos_alert_once_then_recover() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let stale = repo_with(dir.path(), "Base", Some(&in_hours(30)));
    let expired = repo_with(dir.path(), "Common", Some(&in_hours(-1)));
    let missing = repo_with(dir.path(), "Gone", None);

    let (code, out) = run(&state, &[&stale, &expired, &missing], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ALERT [urgent] ur: ") && out.contains("Base is going stale"), "{out}");
    assert!(out.contains("EXPIRED at"), "{out}");
    assert!(out.contains("ALERT [high]") && out.contains("cannot read timestamp.json"), "{out}");
    assert_eq!(out.matches("ALERT").count(), 3, "{out}");

    let (code, out) = run(&state, &[&stale, &expired, &missing], &[]);
    assert_eq!(code, 1);
    assert!(!out.contains("ALERT"), "repeated inside REPEAT_SECS: {out}");
    let (_, out) = run(&state, &[&stale], &[("REPEAT_SECS", "0")]);
    assert!(out.contains("ALERT [urgent]"), "{out}");

    repo_with(dir.path(), "Base", Some(&in_hours(96)));
    let (code, out) = run(&state, &[&stale], &[]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ALERT [default]") && out.contains("recovered"), "{out}");
    let (_, out) = run(&state, &[&stale], &[]);
    assert!(!out.contains("ALERT"), "{out}");
}

#[test]
fn garbage_and_empty_config() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path().join("Odd");
    std::fs::create_dir_all(r.join("metadata")).unwrap();
    std::fs::write(r.join("metadata/timestamp.json"), "<html>not json</html>").unwrap();
    let (code, out) = run(&dir.path().join("state"), &[&r], &[]);
    assert_eq!(code, 1);
    assert!(out.contains("no expires field"), "{out}");
    let (code, out) = run(&dir.path().join("state"), &[], &[]);
    assert_eq!(code, 2, "{out}");
}

type Posted = (Vec<(String, String)>, String);

/// Serves one ntfy POST and hands back its headers and body.
fn ntfy_stub() -> (String, std::sync::mpsc::Receiver<Posted>) {
    ntfy_stub_answering(&[200])
}

/// Serves one ntfy POST per status in `codes`, answering each with it.
fn ntfy_stub_answering(codes: &[u16]) -> (String, std::sync::mpsc::Receiver<Posted>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let codes = codes.to_vec();
    std::thread::spawn(move || {
        for code in codes {
            let Ok(mut req) = server.recv() else { return };
            let headers: Vec<(String, String)> = req
                .headers()
                .iter()
                .map(|h| (h.field.to_string().to_ascii_lowercase(), h.value.to_string()))
                .collect();
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let _ = req.respond(tiny_http::Response::empty(code));
            let _ = tx.send((headers, body));
        }
    });
    (format!("http://{addr}/ur"), rx)
}

fn header(headers: &[(String, String)], k: &str) -> Option<String> {
    headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.clone())
}

#[test]
fn an_alert_reaches_ntfy_with_its_token_off_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let stale = repo_with(dir.path(), "Base", Some(&in_hours(30)));
    let (url, rx) = ntfy_stub();
    let (code, out) = run(&dir.path().join("state"), &[&stale], &[("NTFY_URL", &url), ("NTFY_TOKEN", "tk_x")]);
    assert_eq!(code, 1, "{out}");
    let (headers, body) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(header(&headers, "priority").as_deref(), Some("urgent"));
    assert_eq!(header(&headers, "authorization").as_deref(), Some("Bearer tk_x"));
    assert!(header(&headers, "title").unwrap().ends_with("Base is going stale"));
    assert!(body.contains("expires"), "{body}");
}

#[test]
fn the_token_comes_from_a_file_or_the_unit_credential() {
    let dir = tempfile::tempdir().unwrap();
    let stale = repo_with(dir.path(), "Base", Some(&in_hours(30)));
    let file = dir.path().join("token");
    std::fs::write(&file, "tk_file\n").unwrap();
    let (url, rx) = ntfy_stub();
    run(&dir.path().join("s1"), &[&stale], &[("NTFY_URL", &url), ("NTFY_TOKEN_FILE", file.to_str().unwrap())]);
    let (headers, _) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(header(&headers, "authorization").as_deref(), Some("Bearer tk_file"));

    let creds = dir.path().join("creds");
    std::fs::create_dir_all(&creds).unwrap();
    std::fs::write(creds.join("ntfy-token"), "tk_cred").unwrap();
    let (url, rx) = ntfy_stub();
    run(&dir.path().join("s2"), &[&stale], &[("NTFY_URL", &url), ("CREDENTIALS_DIRECTORY", creds.to_str().unwrap())]);
    let (headers, _) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(header(&headers, "authorization").as_deref(), Some("Bearer tk_cred"));

    let (code, out) = run(&dir.path().join("s3"), &[&stale], &[("NTFY_TOKEN_FILE", "/nonexistent/token")]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("cannot read NTFY_TOKEN_FILE"), "{out}");
}

#[test]
fn a_url_repo_is_read_over_http() {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    let json = format!(r#"{{"signed":{{"expires":"{}"}}}}"#, in_hours(96));
    std::thread::spawn(move || {
        if let Ok(req) = server.recv() {
            let ok = req.url() == "/repo/Base/metadata/timestamp.json";
            let resp = tiny_http::Response::from_string(json).with_status_code(if ok { 200 } else { 404 });
            let _ = req.respond(resp);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let url = PathBuf::from(format!("http://{addr}/repo/Base/"));
    let (code, out) = run(&dir.path().join("state"), &[&url], &[]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn a_knob_that_is_not_whole_seconds_is_a_config_error() {
    let dir = tempfile::tempdir().unwrap();
    let stale = repo_with(dir.path(), "Base", Some(&in_hours(30)));
    for (k, v) in [("MIN_LEFT_SECS", "2d"), ("REPEAT_SECS", "6h")] {
        let (code, out) = run(&dir.path().join("state"), &[&stale], &[(k, v)]);
        assert_eq!(code, 2, "{k}={v}: {out}");
        assert!(out.contains(&format!("{k} must be whole seconds")), "{out}");
        assert!(!out.contains("ALERT"), "{out}");
    }
}

#[test]
fn a_failed_ntfy_send_is_retried_on_the_next_run() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let stale = repo_with(dir.path(), "Base", Some(&in_hours(30)));
    let (url, rx) = ntfy_stub_answering(&[500, 200]);
    let (code, out) = run(&state, &[&stale], &[("NTFY_URL", &url)]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ntfy send to") && out.contains("failed"), "{out}");
    run(&state, &[&stale], &[("NTFY_URL", &url)]);
    for _ in 0..2 {
        let (headers, _) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(header(&headers, "priority").as_deref(), Some("urgent"));
    }

    repo_with(dir.path(), "Base", Some(&in_hours(96)));
    let (url, rx) = ntfy_stub_answering(&[500, 200]);
    let (code, out) = run(&state, &[&stale], &[("NTFY_URL", &url)]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("failed"), "{out}");
    run(&state, &[&stale], &[("NTFY_URL", &url)]);
    for _ in 0..2 {
        let (headers, body) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(header(&headers, "priority").as_deref(), Some("default"));
        assert!(header(&headers, "title").unwrap().ends_with("Base recovered"));
        assert!(body.contains("fresh again"), "{body}");
    }
    let (_, out) = run(&state, &[&stale], &[("NTFY_URL", &url)]);
    assert!(!out.contains("ALERT"), "{out}");
}

#[test]
fn the_thresholds_follow_the_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let far = repo_with(dir.path(), "Frozen", Some("2099-01-01T00:00:00Z"));
    let (code, out) = run(&dir.path().join("s1"), &[&far], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ALERT [high]") && out.contains("further out than the 345600s TTL"), "{out}");
    let (code, out) = run(&dir.path().join("s2"), &[&far], &[("TTL_SECS", "4000000000")]);
    assert_eq!(code, 0, "{out}");

    let four_days = repo_with(dir.path(), "Base", Some(&in_hours(96)));
    let (code, out) = run(&dir.path().join("s3"), &[&four_days], &[("TTL_SECS", "864000")]);
    assert_eq!(code, 1, "under half of a 10-day TTL: {out}");
    let (code, out) = run(&dir.path().join("s4"), &[&four_days], &[("TTL_SECS", "864000"), ("MIN_LEFT_SECS", "3600")]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&dir.path().join("s5"), &[&four_days], &[("TTL_SECS", "4d")]);
    assert_eq!(code, 2, "{out}");
}

#[test]
fn a_damaged_state_file_does_not_stop_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let a = repo_with(dir.path(), "Base", Some(&in_hours(30)));
    let b = repo_with(dir.path(), "Common", Some(&in_hours(30)));
    run(&state, &[&a, &b], &[]);
    for f in std::fs::read_dir(&state).unwrap() {
        std::fs::write(f.unwrap().path(), "bad 12:00\n").unwrap();
    }
    let (code, out) = run(&state, &[&a, &b], &[]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(out.matches("ALERT [urgent]").count(), 2, "{out}");
    assert!(!out.contains("syntax"), "{out}");
}

#[test]
fn odd_repo_names_and_tokens_stay_apart_or_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let ab = repo_with(dir.path(), "a/b", Some(&in_hours(30)));
    let a_b = repo_with(dir.path(), "a_b", Some(&in_hours(30)));
    let (_, out) = run(&state, &[&ab, &a_b], &[]);
    assert_eq!(out.matches("ALERT").count(), 2, "{out}");
    assert_eq!(std::fs::read_dir(&state).unwrap().count(), 2);

    repo_with(dir.path(), "G1", Some(&in_hours(30)));
    repo_with(dir.path(), "G2", Some(&in_hours(30)));
    let glob = dir.path().join("G*");
    let (code, out) = run(&dir.path().join("s2"), &[&glob], &[]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(out.matches("ALERT").count(), 1, "the entry is not globbed: {out}");
    assert!(out.contains("cannot read timestamp.json"), "{out}");

    let (code, out) = run(&dir.path().join("s3"), &[&ab], &[("NTFY_TOKEN", "tk_\"x")]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("only letters, digits"), "{out}");
    assert!(!out.contains("tk_"), "{out}");
}

#[test]
fn an_unparseable_expires_or_a_404_alerts() {
    let dir = tempfile::tempdir().unwrap();
    let odd = repo_with(dir.path(), "Odd", Some("9999-99-99T99:99:99Z"));
    let (code, out) = run(&dir.path().join("s1"), &[&odd], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ALERT [high]") && out.contains("unreadable expires 9999-99-99T99:99:99Z"), "{out}");

    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    std::thread::spawn(move || {
        if let Ok(req) = server.recv() {
            let body = format!(r#"{{"signed":{{"expires":"{}"}}}}"#, in_hours(96));
            let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(404));
        }
    });
    let url = PathBuf::from(format!("http://{addr}/repo/Base"));
    let (code, out) = run(&dir.path().join("s2"), &[&url], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ALERT [high]") && out.contains("cannot read timestamp.json"), "{out}");
}

#[test]
fn the_first_expires_is_read_however_the_json_is_laid_out() {
    let dir = tempfile::tempdir().unwrap();
    let (real, decoy) = (in_hours(30), in_hours(96));
    let pretty = dir.path().join("Pretty");
    std::fs::create_dir_all(pretty.join("metadata")).unwrap();
    let json = format!("{{\n  \"signed\": {{\n    \"_type\": \"timestamp\",\n    \"expires\": \"{real}\",\n    \"meta\": {{\n      \"x\": {{\"expires\": \"{decoy}\"}}\n    }}\n  }}\n}}\n");
    std::fs::write(pretty.join("metadata/timestamp.json"), json).unwrap();
    let one_line = dir.path().join("OneLine");
    std::fs::create_dir_all(one_line.join("metadata")).unwrap();
    let json = format!(r#"{{"signed":{{"expires":"{real}","meta":{{"x":{{"expires":"{decoy}"}}}}}}}}"#);
    std::fs::write(one_line.join("metadata/timestamp.json"), json).unwrap();
    let (code, out) = run(&dir.path().join("state"), &[&pretty, &one_line], &[]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(out.matches(&format!("expires {real};")).count(), 2, "{out}");
}
