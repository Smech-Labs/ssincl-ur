//! The Uds client against a one-shot HTTP stub on a temp-dir socket, plus the wire shapes it sends and reads.

use dispatch_tui::client::{Converge, LayoutApi, MaintApi, RepoPatch, RoundOutcome, Uds};
use dispatch_tui::error::Error;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;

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
        let listener = UnixListener::bind(self.layout.socket("api")).unwrap();
        let body = body.to_string();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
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
        })
    }

    fn uds(&self) -> Uds {
        Uds::new(&self.layout)
    }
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
