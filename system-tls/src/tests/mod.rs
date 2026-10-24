use super::*;

use std::io::BufRead;
use std::net::TcpListener;

mod pki;

static PKI: LazyLock<pki::Pki> = LazyLock::new(pki::mint);

/// An https server on 127.0.0.1 whose leaf chains to the test CA, answering "ok".
fn serve() -> u16 {
    let chain = vec![CertificateDer::from(PKI.leaf_der.clone())];
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(PKI.leaf_key_pkcs8.clone()).into();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = io::BufReader::new(rustls::StreamOwned::new(conn, tcp));
                let mut line = String::new();
                while tls.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let tls = tls.get_mut();
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    port
}

fn get(tls: &Arc<SystemTls>, host: &str, port: u16) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new().tls_connector(tls.clone()).build();
    agent
        .get(&format!("https://{host}:{port}/"))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())
}

fn bundle(dir: &tempfile::TempDir, name: &str, pem: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, pem).unwrap();
    path
}

/// Replace `path` by rename, the way ca-trust flips its `live` link.
fn replace(path: &Path, pem: &[u8]) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, pem).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

#[test]
fn a_trusted_bundle_completes_a_request() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let tls = Arc::new(SystemTls::new(Some(bundle(&dir, "cert.pem", &PKI.ca_pem))));
    assert_eq!(get(&tls, "localhost", port).unwrap(), "ok");
    assert_eq!(get(&tls, "127.0.0.1", port).unwrap(), "ok");
}

#[test]
fn a_bundle_without_the_issuer_refuses_the_server() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let tls = Arc::new(SystemTls::new(Some(bundle(
        &dir,
        "cert.pem",
        &PKI.other_ca_pem,
    ))));
    let err = get(&tls, "localhost", port).unwrap_err();
    assert!(err.contains("UnknownIssuer"), "{err}");
}

#[test]
fn a_name_the_leaf_does_not_carry_is_refused() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let tls = SystemTls::new(Some(bundle(&dir, "cert.pem", &PKI.ca_pem)));
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let err = ureq::TlsConnector::connect(&tls, "example.org", Box::new(tcp))
        .unwrap_err()
        .to_string();
    assert!(err.contains("not valid for name \"example.org\""), "{err}");
}

#[test]
fn a_missing_bundle_names_its_path_and_is_retried() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.pem");
    let tls = Arc::new(SystemTls::new(Some(path.clone())));
    let err = get(&tls, "localhost", port).unwrap_err();
    assert!(
        err.contains(&format!("TLS trust store {}", path.display())),
        "{err}"
    );
    std::fs::write(&path, &PKI.ca_pem).unwrap();
    assert_eq!(get(&tls, "localhost", port).unwrap(), "ok");
}

#[test]
fn a_bundle_with_no_anchors_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    for (name, pem) in [("empty.pem", &b""[..]), ("key.pem", &PKI.leaf_key_pem[..])] {
        let path = bundle(&dir, name, pem);
        let err = SystemTls::new(Some(path.clone())).config().unwrap_err();
        assert_eq!(
            err,
            format!("no trust anchors in TLS trust store {}", path.display())
        );
    }
}

#[test]
fn a_malformed_bundle_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = bundle(
        &dir,
        "cert.pem",
        b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    );
    let err = SystemTls::new(Some(path.clone())).config().unwrap_err();
    assert!(
        err.starts_with(&format!("TLS trust store {}: ", path.display())),
        "{err}"
    );
}

#[test]
fn an_unusable_certificate_is_skipped_not_fatal() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let mut pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec();
    pem.extend_from_slice(&PKI.ca_pem);
    let tls = Arc::new(SystemTls::new(Some(bundle(&dir, "cert.pem", &pem))));
    assert_eq!(get(&tls, "localhost", port).unwrap(), "ok");
}

#[test]
fn an_unchanged_bundle_is_not_reread() {
    let dir = tempfile::tempdir().unwrap();
    let tls = SystemTls::new(Some(bundle(&dir, "cert.pem", &PKI.ca_pem)));
    let first = tls.config().unwrap();
    assert!(Arc::ptr_eq(&first, &tls.config().unwrap()));
}

#[test]
fn a_replaced_bundle_withdraws_and_restores_trust() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let path = bundle(&dir, "cert.pem", &PKI.ca_pem);
    let tls = Arc::new(SystemTls::new(Some(path.clone())));
    let first = tls.config().unwrap();
    assert_eq!(get(&tls, "localhost", port).unwrap(), "ok");

    replace(&path, &PKI.other_ca_pem);
    assert!(!Arc::ptr_eq(&first, &tls.config().unwrap()));
    let err = get(&tls, "localhost", port).unwrap_err();
    assert!(err.contains("UnknownIssuer"), "{err}");

    replace(&path, &PKI.ca_pem);
    assert_eq!(get(&tls, "localhost", port).unwrap(), "ok");
}

#[test]
fn the_environment_names_the_bundle() {
    assert_eq!(resolve_bundle(None), PathBuf::from(DEFAULT_BUNDLE));
    assert_eq!(
        resolve_bundle(Some("".into())),
        PathBuf::from(DEFAULT_BUNDLE)
    );
    assert_eq!(
        resolve_bundle(Some("/x/ca.pem".into())),
        PathBuf::from("/x/ca.pem")
    );
}

#[test]
fn bracketed_ipv6_hosts_lose_their_brackets() {
    assert_eq!(
        server_name("[::1]").unwrap(),
        ServerName::IpAddress("::1".parse::<std::net::IpAddr>().unwrap().into())
    );
    assert_eq!(
        server_name("example.org").unwrap(),
        ServerName::try_from("example.org").unwrap()
    );
    let err = server_name("bad name").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        err.to_string().starts_with("TLS server name `bad name`: "),
        "{err}"
    );
}

#[test]
fn apply_installs_the_system_store_connector() {
    let port = serve();
    let agent = apply(ureq::AgentBuilder::new()).build();
    let err = agent
        .get(&format!("https://localhost:{port}/"))
        .call()
        .unwrap_err()
        .to_string();
    assert!(!err.contains("no TLS backend"), "{err}");
    assert!(
        err.contains("UnknownIssuer") || err.contains("TLS trust store"),
        "{err}"
    );
}

#[test]
fn the_stream_reports_its_socket() {
    let port = serve();
    let dir = tempfile::tempdir().unwrap();
    let tls = SystemTls::new(Some(bundle(&dir, "cert.pem", &PKI.ca_pem)));
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let addr = tcp.peer_addr().unwrap();
    let stream = ureq::TlsConnector::connect(&tls, "localhost", Box::new(tcp)).unwrap();
    assert_eq!(stream.socket().unwrap().peer_addr().unwrap(), addr);
    assert_eq!(format!("{stream:?}"), "system_tls::Stream");
}

#[test]
fn an_agent_without_the_connector_cannot_speak_https() {
    let port = serve();
    let err = ureq::AgentBuilder::new()
        .build()
        .get(&format!("https://localhost:{port}/"))
        .call()
        .unwrap_err()
        .to_string();
    assert!(err.contains("no TLS backend is configured"), "{err}");
}
