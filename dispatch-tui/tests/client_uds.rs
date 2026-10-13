//! The Uds client against a one-shot HTTP stub on a temp-dir socket, plus the wire shapes it sends and reads.

use dispatch_tui::client::{Converge, InFlight, LayoutApi, MaintApi, RepoPatch, RoundOutcome, Uds, Watch};
use dispatch_tui::error::Error;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct Stub {
    _dir: tempfile::TempDir,
    layout: deploy_env::Layout,
}

impl Stub {
    fn new() -> Stub {
        let dir = tempfile::tempdir().unwrap();
        let layout = deploy_env::Layout::under(dir.path());
        let seed = layout.key_file("auth.seed");
        std::fs::create_dir_all(seed.parent().unwrap()).unwrap();
        std::fs::write(&seed, format!("{}\n", "ab".repeat(32))).unwrap();
        std::fs::create_dir_all(layout.socket("api").parent().unwrap()).unwrap();
        Stub { _dir: dir, layout }
    }

    /// Answer one request with `status` and `body`; the handle yields the request as received.
    fn answer(&self, status: u16, body: &str) -> JoinHandle<String> {
        let h = self.answer_each(vec![(status, body.to_string())]);
        std::thread::spawn(move || h.join().unwrap().remove(0))
    }

    /// Answer one request per reply, in order. A request that never comes
    /// panics the stub after a deadline rather than hanging the join.
    fn answer_each(&self, replies: Vec<(u16, String)>) -> JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(self.layout.socket("api")).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            replies
                .into_iter()
                .map(|(status, body)| serve(&listener, status, &body))
                .collect()
        })
    }

    fn uds(&self) -> Uds {
        Uds::new(&self.layout)
    }
}

fn serve(listener: &UnixListener, status: u16, body: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut conn = loop {
        match listener.accept() {
            Ok((c, _)) => break c,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("no request reached the stub: {e}"),
        }
    };
    conn.set_nonblocking(false).unwrap();
    let mut req = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = conn.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        req.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
        let Some(end) = text.find("\r\n\r\n") else {
            continue;
        };
        let len = text[..end]
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if req.len() >= end + 4 + len {
            break;
        }
    }
    write!(
        conn,
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    String::from_utf8_lossy(&req).to_string()
}

const EMPTY: &str = r#"{"registries":[],"repos":[]}"#;

#[test]
fn a_2xx_round_trips_with_a_bearer_token() {
    let s = Stub::new();
    let h = s.answer(200, EMPTY);
    let snap = s.uds().snapshot().unwrap();
    assert!(snap.repos.is_empty());
    let req = h.join().unwrap();
    assert!(req.starts_with("GET /api/v1/layout HTTP/1.1\r\n"), "{req}");
    assert!(req.to_ascii_lowercase().contains("authorization: bearer "), "{req}");
}

#[test]
fn a_non_2xx_is_an_api_error_carrying_the_status() {
    for status in [404u16, 409, 500] {
        let s = Stub::new();
        let h = s.answer(status, "refused");
        match s.uds().delete_repo("Base", false) {
            Err(Error::Api { status: got, body, .. }) => {
                assert_eq!(got, status);
                assert_eq!(body, "refused");
            }
            other => panic!("{status}: {other:?}"),
        }
        h.join().unwrap();
    }
}

#[test]
fn an_error_body_reaches_the_caller_without_control_characters() {
    let s = Stub::new();
    let h = s.answer(409, "no\x1b[2J\x1b]52;c;eA==\x07");
    match s.uds().delete_repo("Base", false) {
        Err(Error::Api { body, .. }) => assert_eq!(body, "no?[2J?]52;c;eA==?"),
        other => panic!("{other:?}"),
    }
    h.join().unwrap();
}

#[test]
fn force_sets_the_override_query() {
    let s = Stub::new();
    let h = s.answer(200, EMPTY);
    s.uds().delete_repo("Base", true).unwrap();
    assert!(h.join().unwrap().starts_with("DELETE /api/v1/layout/repos/Base?override=true "));

    let h = {
        std::fs::remove_file(s.layout.socket("api")).unwrap();
        s.answer(200, EMPTY)
    };
    s.uds().delete_repo("Base", false).unwrap();
    assert!(h.join().unwrap().starts_with("DELETE /api/v1/layout/repos/Base HTTP/1.1"));
}

#[test]
fn a_patch_sends_null_to_clear_and_omits_what_it_leaves_alone() {
    let s = Stub::new();
    let h = s.answer(200, EMPTY);
    let patch = RepoPatch {
        realizes: Some(None),
        ..Default::default()
    };
    s.uds().patch_repo("Base", &patch, false).unwrap();
    let req = h.join().unwrap();
    assert!(req.ends_with("\r\n\r\n{\"realizes\":null}"), "{req}");
}

#[test]
fn a_missing_socket_is_unreachable_and_a_missing_seed_is_io() {
    let s = Stub::new();
    assert!(matches!(s.uds().snapshot(), Err(Error::Unreachable { .. })));
    std::fs::remove_file(s.layout.key_file("auth.seed")).unwrap();
    assert!(matches!(s.uds().snapshot(), Err(Error::Io { .. })));
}

#[test]
fn an_unparseable_body_is_a_wire_error() {
    let s = Stub::new();
    let h = s.answer(200, "not json");
    assert!(matches!(s.uds().snapshot(), Err(Error::Wire(_))));
    h.join().unwrap();
}

#[test]
fn repo_patch_serializes_sparsely() {
    assert_eq!(serde_json::to_string(&RepoPatch::default()).unwrap(), "{}");
    let p = RepoPatch {
        buildroot_repo: Some(Some("Buildroot-9.3".into())),
        watch_cve: Some(false),
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_string(&p).unwrap(),
        r#"{"buildroot_repo":"Buildroot-9.3","watch_cve":false}"#
    );
}

#[test]
fn converge_keeps_only_list_lengths() {
    let c: Converge =
        serde_json::from_str(r#"{"repo":"Base","built":["a","b"],"blocked":[1],"cycles":[]}"#)
            .unwrap();
    assert_eq!((c.built, c.blocked, c.cycles, c.buildable), (2, 1, 0, 0));
    assert!(serde_json::from_str::<Converge>(r#"{"built":3}"#).is_err());
}

#[test]
fn a_round_outcome_names_its_attestation_only_on_a_pass() {
    let pass: RoundOutcome =
        serde_json::from_str(r#"{"FixedPoint":{"total":7,"attestation":"/r/a.toml"}}"#).unwrap();
    assert_eq!(pass.summary(), "fixed-point PASSED over 7 targets");
    assert_eq!(pass.attestation(), Some(std::path::Path::new("/r/a.toml")));
    let fail: RoundOutcome =
        serde_json::from_str(r#"{"Diverged":{"fail_count":3,"report":"x"}}"#).unwrap();
    assert_eq!(fail.summary(), "fixed-point FAILED: 3 target(s) diverged");
    assert_eq!(fail.attestation(), None);
    let open: RoundOutcome = serde_json::from_str(r#"{"NotClosed":"x"}"#).unwrap();
    assert!(open.summary().contains("not self-hosting"));
}

#[test]
fn watch_any_and_all_need_every_flag_considered() {
    let one = |i: usize| {
        let mut f = [false; 4];
        f[i] = true;
        Watch { upstream: f[0], cve: f[1], bump: f[2], malware: f[3] }
    };
    for i in 0..4 {
        assert!(one(i).any(), "{i}");
        assert!(!one(i).all(), "{i}");
    }
    let all_but = |i: usize| {
        let mut f = [true; 4];
        f[i] = false;
        Watch { upstream: f[0], cve: f[1], bump: f[2], malware: f[3] }
    };
    for i in 0..4 {
        assert!(!all_but(i).all(), "{i}");
        assert!(all_but(i).any(), "{i}");
    }
    assert!(!Watch::default().any());
    assert!(Watch { upstream: true, cve: true, bump: true, malware: true }.all());
}

#[test]
fn in_flight_joins_running_and_pending_jobs_to_their_runs_repo() {
    let s = Stub::new();
    let h = s.answer_each(vec![
        (200, r#"[{"id":"r1","stage_repo":"Base"},{"id":"r2","stage_repo":"Common"}]"#.into()),
        (200, r#"[{"id":"j1","run_id":"r1","recipe":"zstd","state":"running"}]"#.into()),
        (
            200,
            r#"[{"id":"j2","run_id":"r2","recipe":"xz","state":"pending"},
                {"id":"j3","run_id":"gone","recipe":"perl","state":"pending"}]"#
                .into(),
        ),
    ]);
    let got = s.uds().in_flight().unwrap();
    let reqs = h.join().unwrap();
    assert!(reqs[0].starts_with("GET /api/v1/runs "), "{}", reqs[0]);
    assert!(reqs[1].starts_with("GET /api/v1/jobs?state=running "), "{}", reqs[1]);
    assert!(reqs[2].starts_with("GET /api/v1/jobs?state=pending "), "{}", reqs[2]);
    let f = |job: &str, run: &str, repo: &str, recipe: &str, state: &str| InFlight {
        job_id: job.into(),
        run_id: run.into(),
        repo: repo.into(),
        recipe: recipe.into(),
        state: state.into(),
    };
    assert_eq!(
        got,
        [
            f("j1", "r1", "Base", "zstd", "running"),
            f("j2", "r2", "Common", "xz", "pending"),
            f("j3", "gone", "", "perl", "pending"),
        ]
    );
}

#[test]
fn converge_status_reads_every_entry() {
    let s = Stub::new();
    let h = s.answer(200, r#"[{"repo":"Base","built":["a"]},{"repo":"Common"}]"#);
    let got = s.uds().converge_status().unwrap();
    assert!(h.join().unwrap().starts_with("GET /api/v1/converge/status "));
    let repos: Vec<(&str, usize)> = got.iter().map(|c| (c.repo.as_str(), c.built)).collect();
    assert_eq!(repos, [("Base", 1), ("Common", 0)]);
}

#[test]
fn cancel_run_deletes_the_job_and_reports_a_refusal() {
    let s = Stub::new();
    let h = s.answer(204, "");
    s.uds().cancel_run("j1").unwrap();
    assert!(h.join().unwrap().starts_with("DELETE /api/v1/jobs/j1 "));

    std::fs::remove_file(s.layout.socket("api")).unwrap();
    let h = s.answer(404, "no such job");
    assert!(matches!(s.uds().cancel_run("j1"), Err(Error::Api { status: 404, .. })));
    h.join().unwrap();
}

#[test]
fn a_round_is_posted_and_its_outcome_read() {
    let s = Stub::new();
    let h = s.answer(200, r#"{"FixedPoint":{"total":7,"attestation":"/r/a.toml"}}"#);
    let o = s.uds().round("buildroot", "Buildroot-9.2", "Buildroot-9.3").unwrap();
    assert_eq!(o.summary(), "fixed-point PASSED over 7 targets");
    let req = h.join().unwrap();
    assert!(req.starts_with("POST /api/v1/round "), "{req}");
    assert!(
        req.ends_with(r#"{"registry":"buildroot","stage1":"Buildroot-9.2","stage2":"Buildroot-9.3"}"#),
        "{req}"
    );
}

#[test]
fn install_root_posts_the_root_bytes_verbatim_and_reads_the_answer() {
    let s = Stub::new();
    let h = s.answer(
        200,
        r#"{"repo":"Base","version":4,"sha256":"aa","expires":"2028-10-13T00:00:00Z","public":true}"#,
    );
    let r = s.uds().install_root("Base", br#"{"signed":{}}"#).unwrap();
    assert_eq!((r.repo.as_str(), r.version, r.public), ("Base", 4, true));
    let req = h.join().unwrap();
    assert!(req.starts_with("POST /api/v1/layout/repos/Base/install-root HTTP/1.1\r\n"), "{req}");
    assert!(req.ends_with("\r\n\r\n{\"signed\":{}}"), "{req}");
}
