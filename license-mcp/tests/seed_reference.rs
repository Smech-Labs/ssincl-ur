//! `license-api seed-reference` and `reference::seed`, offline: the fetch
//! path runs against a loopback HTTP server.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

use license_mcp::Error;
use license_mcp::reference::{self, CUSTOM_TEXTS};

fn seed(args: &[&str], root: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_smech-license-api"))
        .arg("seed-reference")
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .expect("spawn license-api")
}

#[test]
fn if_empty_leaves_a_seeded_dir_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("var/lib/dispatcher/license/reference");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("MIT.txt"), "local").unwrap();

    let out = seed(&["--if-empty"], tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("left untouched"));
    assert_eq!(std::fs::read_to_string(dir.join("MIT.txt")).unwrap(), "local");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}

#[test]
fn an_unknown_flag_exits_two() {
    let tmp = tempfile::tempdir().unwrap();
    let out = seed(&["--force"], tmp.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unexpected argument \"--force\""));
    assert!(!tmp.path().join("var").exists());
}

fn fixture() -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    let filler: Vec<u8> = (0..300_000u32).flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
    for (path, body) in [
        ("license-list-data-9.9/text/MIT.txt", &b"mit body"[..]),
        ("license-list-data-9.9/text/0BSD.txt", &b"0bsd body"[..]),
        ("license-list-data-9.9/json/filler.bin", &filler[..]),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, path, body).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap()
}

fn sha256(body: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect()
}

/// Serves `/full`, `/cut` (a Content-Length it never delivers), `/moved`
/// (302 to /full) and 404 for anything else, one request per connection.
fn serve(body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head);
            let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
            let ok = |n: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n");
            let _ = match path.as_str() {
                "/full" => conn.write_all(ok(body.len()).as_bytes()).and_then(|()| conn.write_all(&body)),
                "/cut" => conn
                    .write_all(ok(body.len()).as_bytes())
                    .and_then(|()| conn.write_all(&body[..body.len() / 2])),
                "/moved" => conn.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /full\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
                _ => conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            };
        }
    });
    base
}

fn listing(dir: &Path) -> Vec<String> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn seeded_names() -> Vec<String> {
    let mut want = vec!["0BSD.txt".to_string(), "MIT.txt".to_string()];
    want.extend(CUSTOM_TEXTS.iter().map(|(n, _)| n.to_string()));
    want.sort();
    want
}

#[test]
fn a_full_200_seeds_every_text_plus_the_custom_ones() {
    let body = fixture();
    let base = serve(body.clone());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("reference");
    let n = reference::seed(&dir, &format!("{base}/full"), &sha256(&body)).unwrap();
    assert_eq!((n.spdx, n.custom), (2, CUSTOM_TEXTS.len()));
    assert_eq!(listing(&dir), seeded_names());
    assert_eq!(std::fs::read_to_string(dir.join("MIT.txt")).unwrap(), "mit body");
    assert!(reference::is_seeded(&dir));
    assert_eq!(listing(tmp.path()), ["reference"]);
}

#[test]
fn a_redirect_is_followed() {
    let body = fixture();
    let base = serve(body.clone());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("reference");
    reference::seed(&dir, &format!("{base}/moved"), &sha256(&body)).unwrap();
    assert_eq!(listing(&dir), seeded_names());
}

#[test]
fn a_200_cut_mid_stream_writes_nothing() {
    let body = fixture();
    let base = serve(body.clone());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("reference");
    let err = reference::seed(&dir, &format!("{base}/cut"), &sha256(&body)).unwrap_err();
    assert!(matches!(err, Error::Fetch { .. } | Error::ReferenceDigest { .. }), "{err}");
    assert!(!reference::is_seeded(&dir));
    assert!(listing(tmp.path()).is_empty());
}

#[test]
fn a_404_is_a_fetch_error_and_leaves_a_seeded_dir_alone() {
    let base = serve(fixture());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("reference");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("Old.txt"), "old").unwrap();
    let err = reference::seed(&dir, &format!("{base}/gone"), &sha256(b"")).unwrap_err();
    assert!(matches!(&err, Error::Fetch { reason, .. } if reason.contains("404")), "{err}");
    assert_eq!(listing(&dir), ["Old.txt"]);
    assert_eq!(listing(tmp.path()), ["reference"]);
}

#[test]
fn a_body_off_the_pin_writes_nothing() {
    let base = serve(fixture());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("reference");
    let err = reference::seed(&dir, &format!("{base}/full"), reference::SPDX_TARBALL_SHA256).unwrap_err();
    assert!(matches!(err, Error::ReferenceDigest { .. }), "{err}");
    assert!(listing(tmp.path()).is_empty());
}
