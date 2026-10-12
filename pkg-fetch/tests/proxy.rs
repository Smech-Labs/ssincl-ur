//! Fetches through a configured proxy, against a loopback stand-in for it.
//! Its own process, because the configured proxy is process-wide.

use std::io::{BufRead, Write};
use std::sync::mpsc;

use pkg_fetch::{FetchRequest, Verification, fetch};
use sha2::{Digest, Sha256};

const VARS: &[&str] = &[
    "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
    "no_proxy", "NO_PROXY",
];

/// Answers every connection with `body` and reports its request line.
fn stand_in(body: &'static [u8]) -> (String, mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let mut line = String::new();
            if std::io::BufReader::new(&sock).read_line(&mut line).is_err() {
                continue;
            }
            let _ = tx.send(line.trim_end().to_string());
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(body);
        }
    });
    (format!("http://{addr}"), rx)
}

#[test]
fn sources_are_fetched_through_the_configured_proxy() {
    if let Some(v) = VARS.iter().find(|v| std::env::var_os(v).is_some()) {
        eprintln!("skipping: {v} is set, and the environment wins over the configured proxy");
        return;
    }
    const BODY: &[u8] = b"a source tarball";
    let sha = hex::encode(Sha256::digest(BODY));
    let url = "http://src.example.invalid/pkg/f-1.0.tar.gz";
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("f.tar.gz");
    let allowed = ["src.example.invalid".to_string()];
    let req = FetchRequest {
        url,
        verification: Verification::KnownSha256 { sha256: &sha },
        destination: &dest,
        max_bytes: None,
        allowed_hosts: Some(&allowed),
    };

    let (proxy, lines) = stand_in(BODY);
    net_proxy::configure_proxy(net_proxy::ProxyConfig { proxy: Some(proxy), ..Default::default() })
        .unwrap();
    fetch(&req).unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), BODY);
    assert_eq!(lines.try_recv().unwrap(), format!("GET {url} HTTP/1.1"));
}
