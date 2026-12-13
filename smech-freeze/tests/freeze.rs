use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use smech_freeze::{Options, Outcome, exit_code, run};

fn serve(routes: Vec<(&'static str, Vec<u8>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            match routes.iter().find(|(p, _)| *p == path) {
                Some((_, body)) => {
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(body);
                }
                None => {
                    let _ = write!(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
        }
    });
    base
}

const TARBALL: &[u8] = b"pretend this is kio-6.20.0.tar.xz";

fn recipe(base: &str) -> String {
    format!(
        r#"# a comment that must survive
[recipe]
name = "kio"
version = "rolling"   # trailing comment
release = 1
description = "d"
homepage = "https://example.org/"
license_hint = "NOASSERTION"

[[source]]
name = "kio"
unpack_to = "."

[source.rolling]
steps = [
  {{ index = "{base}/frameworks/", suffix = "/" }},
  {{ index = "{base}/frameworks/{{1}}/", prefix = "kio-", suffix = ".tar.xz" }},
]
url = "{base}/frameworks/{{1}}/kio-{{2}}.tar.xz"

[build_deps]
needed = []
host_only = []
"#
    )
}

fn setup() -> (tempfile::TempDir, Options, String) {
    let base = serve(vec![
        ("/frameworks/", br#"<a href="6.19/">a</a><a href="6.20/">b</a>"#.to_vec()),
        ("/frameworks/6.20/", br#"<a href="kio-6.19.0.tar.xz">a</a><a href="kio-6.20.0.tar.xz">b</a>"#.to_vec()),
        ("/frameworks/6.20/kio-6.20.0.tar.xz", TARBALL.to_vec()),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let rdir = dir.path().join("rolling/kio");
    fs::create_dir_all(&rdir).unwrap();
    let text = recipe(&base);
    fs::write(rdir.join("recipe.toml"), &text).unwrap();
    let o = Options { registry: dir.path().join("rolling"), cache: dir.path().join("cache"), delay: Duration::ZERO, ..Options::default() };
    (dir, o, text)
}

fn read(dir: &Path) -> String {
    fs::read_to_string(dir.join("rolling/kio/recipe.toml")).unwrap()
}

#[test]
fn freeze_writes_the_pin_keeps_comments_and_roundtrips() {
    let (dir, o, original) = setup();
    let rows = run(&o);
    assert!(matches!(&rows[0].outcome, Outcome::Frozen { old, new } if old == "-" && new == "6.20/6.20.0"), "{rows:?}");
    let text = read(dir.path());
    assert!(text.contains("# a comment that must survive"));
    assert!(text.contains("# trailing comment"));
    assert!(text.contains(r#"version = "6.20.0""#), "{text}");
    assert!(text.contains(r#"pin = ["6.20", "6.20.0"]"#), "{text}");
    assert!(text.contains(&format!(r#"sha256 = "{}""#, hex::encode(Sha256::digest(TARBALL)))), "{text}");
    assert!(text.find("steps =").unwrap() < text.find("pin =").unwrap());
    assert!(text.contains("[build_deps]"));
    // a second run does nothing
    assert!(matches!(run(&o)[0].outcome, Outcome::Skipped(_)));
    // thaw restores the original byte for byte
    let rows = run(&Options { thaw: true, ..o.clone() });
    assert_eq!(rows[0].outcome, Outcome::Thawed);
    assert_eq!(read(dir.path()), original);
    assert!(matches!(run(&Options { thaw: true, ..o }).first().unwrap().outcome, Outcome::Skipped(_)));
}

#[test]
fn check_exit_codes_and_dry_run() {
    let (dir, o, original) = setup();
    let check = Options { check: true, ..o.clone() };
    assert_eq!(exit_code(&run(&check)), 2);
    // dry run writes nothing
    let rows = run(&Options { dry_run: true, ..o.clone() });
    assert!(matches!(rows[0].outcome, Outcome::Frozen { .. }));
    assert_eq!(read(dir.path()), original);
    assert_eq!(exit_code(&run(&check)), 2);
    run(&o);
    assert_eq!(exit_code(&run(&check)), 0);
    // --check never writes
    let after = read(dir.path());
    run(&check);
    assert_eq!(read(dir.path()), after);
}

#[test]
fn an_unreachable_index_fails_that_recipe_and_writes_nothing() {
    let (dir, mut o, original) = setup();
    // port 9 (discard) on loopback refuses connections
    let broken = original.replace(&o_base(&original), "http://127.0.0.1:9");
    fs::write(dir.path().join("rolling/kio/recipe.toml"), &broken).unwrap();
    o.only = vec!["kio".into()];
    let rows = run(&o);
    assert!(matches!(rows[0].outcome, Outcome::Failed(_)), "{rows:?}");
    assert_eq!(exit_code(&rows), 1);
    assert_eq!(read(dir.path()), broken);
}

fn o_base(text: &str) -> String {
    let i = text.find("http://127.0.0.1:").unwrap();
    let rest = &text[i..];
    rest[..rest.find('/').and_then(|_| rest[7..].find('/').map(|j| j + 7)).unwrap()].to_string()
}

#[test]
fn only_filters_and_other_recipes_are_untouched() {
    let (dir, o, original) = setup();
    let rows = run(&Options { only: vec!["nothing".into()], ..o });
    assert!(rows.is_empty());
    assert_eq!(read(dir.path()), original);
}
