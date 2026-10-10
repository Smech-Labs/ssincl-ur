//! Recorded backend responses: one case per live backend, recorded by
//! `live.rs`'s `record_backend_fixtures` and replayed offline by
//! `recorded.rs`. A case dir holds `manifest.txt` (`<status>\t<file>\t<url>`
//! per GET, in request order) and the bodies it names.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use upstream_watcher::{Error, Fetcher, HttpResponse, SourceKind, UreqFetcher, WatchConfig};

pub struct Case {
    pub name: &'static str,
    pub kind: SourceKind,
}

pub fn cases() -> Vec<Case> {
    vec![
        Case { name: "github", kind: SourceKind::GithubReleases { repo: "rhash/RHash".into() } },
        Case {
            name: "anitya",
            kind: SourceKind::ReleaseMonitoringOrg { distro: "Fedora".into(), package: "less".into() },
        },
        Case {
            name: "index",
            kind: SourceKind::FtpIndex {
                url: "https://ftp.gnu.org/gnu/which/".into(),
                version_regex: r"which\-([0-9]+(?:[._][0-9]+)*)\.tar\.gz".into(),
            },
        },
        Case { name: "cratesio", kind: SourceKind::CratesIo { crate_name: "cfg-if".into() } },
        Case { name: "metacpan", kind: SourceKind::MetaCpan { distribution: "Class-Inspector".into() } },
    ]
}

pub fn recorded_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/recorded")
}

pub fn config(case: &Case, scratch: &Path) -> WatchConfig {
    WatchConfig {
        upstream_url: case.kind.default_api_base().to_string(),
        source_kind: case.kind.clone(),
        recipe_dir: scratch.join(case.name),
        state_root: scratch.join("state"),
        poll_interval: Duration::from_secs(0),
    }
}

/// Serves a case's recorded bodies by url; an unrecorded url is a test
/// failure, so a parser that starts asking for something new is caught.
pub struct Replay {
    bodies: Vec<(String, HttpResponse)>,
    pub misses: Mutex<Vec<String>>,
}

impl Replay {
    pub fn load(dir: &Path) -> Self {
        let manifest = std::fs::read_to_string(dir.join("manifest.txt")).unwrap();
        let bodies = manifest
            .lines()
            .map(|line| {
                let mut f = line.splitn(3, '\t');
                let (status, file, url) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
                let body = std::fs::read_to_string(dir.join(file)).unwrap();
                (url.to_string(), HttpResponse { status: status.parse().unwrap(), body })
            })
            .collect();
        Self { bodies, misses: Mutex::new(Vec::new()) }
    }
}

impl Fetcher for Replay {
    fn get(&self, url: &str) -> Result<HttpResponse, Error> {
        match self.bodies.iter().find(|(u, _)| u == url) {
            Some((_, r)) => Ok(r.clone()),
            None => {
                self.misses.lock().unwrap().push(url.to_string());
                Ok(HttpResponse { status: 404, body: String::new() })
            }
        }
    }
}

/// Fetches for real and writes each distinct url's response into `dir`.
pub struct Record {
    dir: PathBuf,
    inner: UreqFetcher,
    seen: Mutex<Vec<String>>,
}

impl Record {
    pub fn new(dir: PathBuf) -> Self {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.txt"), "").unwrap();
        Self { dir, inner: UreqFetcher::new(), seen: Mutex::new(Vec::new()) }
    }
}

impl Fetcher for Record {
    fn get(&self, url: &str) -> Result<HttpResponse, Error> {
        let r = self.inner.get(url)?;
        let mut seen = self.seen.lock().unwrap();
        if !seen.iter().any(|u| u == url) {
            let file = format!("{}.body", seen.len());
            std::fs::write(self.dir.join(&file), ascii_json(&r.body)).unwrap();
            let mut manifest = std::fs::read_to_string(self.dir.join("manifest.txt")).unwrap();
            manifest.push_str(&format!("{}\t{file}\t{url}\n", r.status));
            std::fs::write(self.dir.join("manifest.txt"), manifest).unwrap();
            seen.push(url.to_string());
        }
        Ok(r)
    }
}

/// Fixtures stay ASCII: non-ASCII can only sit inside a JSON string, where
/// a `\uXXXX` escape parses identically. Other bodies are kept verbatim.
fn ascii_json(body: &str) -> String {
    if !body.trim_start().starts_with(['{', '[']) {
        return body.to_string();
    }
    let mut out = String::with_capacity(body.len());
    for c in body.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}
