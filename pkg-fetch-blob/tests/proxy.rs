//! Requests through a configured proxy, against an in-process `tiny_http`
//! server standing in for it. One test, because the configured proxy is
//! process-wide and the steps reconfigure it in turn.

use std::io::Read;
use std::sync::mpsc;
use std::thread;

use pkg_fetch_blob::{HttpStore, ProxyConfig, configure_proxy};
use pkg_install::PayloadStore;
use sha2::{Digest, Sha256};
use tiny_http::{Response, Server};

const VARS: &[&str] = &[
    "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
    "no_proxy", "NO_PROXY",
];

/// Answers every request with `body` and reports the request target it got.
fn serve(body: Vec<u8>) -> (String, mpsc::Receiver<String>) {
    let server = Server::http("127.0.0.1:0").expect("bind");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for req in server.incoming_requests() {
            let _ = tx.send(req.url().to_string());
            let _ = req.respond(Response::from_data(body.clone()));
        }
    });
    (format!("{}:{}", addr.ip(), addr.port()), rx)
}

fn read_all(store: &HttpStore, sha: &str) -> std::io::Result<Vec<u8>> {
    let mut got = Vec::new();
    store.open(sha)?.read_to_end(&mut got)?;
    Ok(got)
}

#[test]
fn requests_go_through_the_configured_proxy() {
    if let Some(v) = VARS.iter().find(|v| std::env::var_os(v).is_some()) {
        eprintln!("skipping: {v} is set, and the environment wins over the configured proxy");
        return;
    }
    let body = b"payload through a proxy".to_vec();
    let sha = hex::encode(Sha256::digest(&body));
    let (proxy, targets) = serve(body.clone());

    configure_proxy(ProxyConfig { proxy: Some(format!("http://{proxy}")), ..Default::default() })
        .unwrap();
    let store = HttpStore::new("http://repo.example.invalid/Base").unwrap().with_retries(0);
    assert_eq!(read_all(&store, &sha).unwrap(), body);
    let target = targets.try_recv().expect("the proxy saw the request");
    assert_eq!(target, store.blob_url(&sha).unwrap(), "absolute-form request target");

    configure_proxy(ProxyConfig { proxy: Some("http://127.0.0.1:1".into()), ..Default::default() })
        .unwrap();
    let store = HttpStore::new("http://repo.example.invalid/Base").unwrap().with_retries(0);
    let err = read_all(&store, &sha).unwrap_err().to_string();
    assert!(err.contains("(via proxy http://127.0.0.1:1)"), "{err}");

    let (direct, hits) = serve(body.clone());
    configure_proxy(ProxyConfig {
        proxy: Some("http://127.0.0.1:1".into()),
        no_proxy: vec!["127.0.0.0/8".into()],
        ..Default::default()
    })
    .unwrap();
    let store = HttpStore::new(format!("http://{direct}")).unwrap().with_retries(0);
    assert_eq!(read_all(&store, &sha).unwrap(), body);
    assert!(hits.try_recv().unwrap().starts_with("/data/"), "origin-form: reached directly");
}
