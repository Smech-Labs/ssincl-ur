//! Existence + checksum probing for a candidate upstream URL.
//!
//! All network access goes through the [`Fetcher`] trait so the logic
//! (sibling discovery, SHA256SUMS parsing) is unit-tested against a
//! fake. [`UreqFetcher`] is the real, blocking implementation.

use serde::Serialize;

use crate::config::Config;
use crate::error::Error;

/// Result of a HEAD (or ranged-GET fallback) request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    pub exists: bool,
    pub content_length: Option<u64>,
}

/// Abstraction over the few HTTP shapes the resolver needs. `get_*`
/// return `Ok(None)` for a 404 (a sibling that simply isn't there),
/// `Err` for transport / oversize failures.
pub trait Fetcher: Send + Sync {
    fn head(&self, url: &str) -> Result<Head, Error>;
    fn get_text(&self, url: &str, max_bytes: u64) -> Result<Option<String>, Error>;
    fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, Error>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Siblings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256sums_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub url: String,
    pub exists: bool,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    pub siblings: Siblings,
    /// sha256 for THIS file extracted from a sibling checksum, if one
    /// published it (`.sha256` sidecar wins over `SHA256SUMS`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Probe `url`: does it exist, and what integrity material sits beside
/// it. Never downloads the tarball body -- only the small sidecars.
pub fn probe_url(f: &dyn Fetcher, url: &str, cfg: &Config) -> Result<ProbeResult, Error> {
    let head = f.head(url)?;

    let mut siblings = Siblings::default();
    let mut sha256: Option<String> = None;

    // 1. `<url>.sha256` -- a per-file checksum sidecar.
    let sha_sidecar = format!("{url}.sha256");
    let filename = split_url_filename(url).map(|(_, name)| name);
    if let Some(body) = get_sidecar(f, &sha_sidecar, cfg)? {
        siblings.sha256_url = Some(sha_sidecar);
        sha256 = parse_sidecar_sha256(&body, filename.as_deref());
    }

    // 2. Parent-directory `SHA256SUMS` (or lowercase `sha256sums`) listing.
    if let Some((parent, filename)) = split_url_filename(url) {
        for listing in ["SHA256SUMS", "sha256sums"] {
            let sums_url = format!("{parent}/{listing}");
            if let Some(body) = get_sidecar(f, &sums_url, cfg)? {
                siblings.sha256sums_url = Some(sums_url);
                if sha256.is_none() {
                    sha256 = lookup_in_sha256sums(&body, &filename);
                }
                break;
            }
        }
    }

    // 3. Detached signature: `.sig` (GNU/KDE) then `.asc` (Apache).
    for ext in [".sig", ".asc"] {
        let sig = format!("{url}{ext}");
        if f.head(&sig)?.exists {
            siblings.sig_url = Some(sig);
            break;
        }
    }

    // 4. kernel.org convention: signs the DECOMPRESSED tar, published as
    // `<name>.tar.sign` beside the compressed `<name>.tar.{xz,gz,...}`.
    if siblings.sig_url.is_none() {
        if let Some(sign_url) = decompressed_tar_sign_url(url) {
            if f.head(&sign_url)?.exists {
                siblings.sig_url = Some(sign_url);
            }
        }
    }

    Ok(ProbeResult {
        exists: head.exists,
        status: head.status,
        content_length: head.content_length,
        url: url.to_string(),
        siblings,
        sha256,
    })
}

/// A sidecar the mirror refuses (403, 500, ...) is reported absent rather
/// than failing the probe; an oversize sidecar still errors.
fn get_sidecar(f: &dyn Fetcher, url: &str, cfg: &Config) -> Result<Option<String>, Error> {
    match f.get_text(url, cfg.max_sidecar_bytes) {
        Err(Error::Http(_)) => Ok(None),
        other => other,
    }
}

/// kernel.org publishes the detached signature over the DECOMPRESSED
/// tar, named by stripping the compression suffix and appending
/// `.sign` -- e.g. `linux-6.1.tar.xz` -> `linux-6.1.tar.sign`.
const COMPRESSED_TAR_SUFFIXES: &[&str] = &[".tar.xz", ".tar.gz", ".tar.bz2", ".tar.lz", ".tar.zst"];

fn decompressed_tar_sign_url(url: &str) -> Option<String> {
    for suffix in COMPRESSED_TAR_SUFFIXES {
        if let Some(base) = url.strip_suffix(suffix) {
            return Some(format!("{base}.tar.sign"));
        }
    }
    None
}

/// Split `https://host/a/b/file.tar.xz?q` into
/// `("https://host/a/b", "file.tar.xz")`. `None` if there's no path
/// segment after the last `/`.
fn split_url_filename(url: &str) -> Option<(String, String)> {
    let q = url.split_once('?').map(|(a, _)| a).unwrap_or(url);
    let (parent, file) = q.rsplit_once('/')?;
    if file.is_empty() {
        return None;
    }
    Some((parent.to_string(), file.to_string()))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// The hash a `.sha256` sidecar publishes for `filename`: a lone bare
/// hash, or the line (coreutils `<hash>  <name>` or BSD
/// `SHA256 (<name>) = <hash>`) whose name is `filename`, optionally
/// behind a directory prefix.
fn parse_sidecar_sha256(body: &str, filename: Option<&str>) -> Option<String> {
    let mut toks = body.split_whitespace();
    if let (Some(tok), None) = (toks.next(), toks.next()) {
        return is_sha256_hex(tok).then(|| tok.to_ascii_lowercase());
    }
    let filename = filename?;
    let names_file = |name: &str| {
        name == filename
            || name
                .strip_suffix(filename)
                .is_some_and(|dir| dir.ends_with('/'))
    };
    for line in body.lines() {
        let line = line.trim();
        let pair = match line.strip_prefix("SHA256 (") {
            Some(tagged) => tagged.rsplit_once(") = ").map(|(name, hex)| (hex, name)),
            None => line.split_once(char::is_whitespace).map(|(hex, rest)| {
                (hex, rest.trim_start_matches(|c: char| c.is_whitespace() || c == '*'))
            }),
        };
        if let Some((hex, name)) = pair {
            if is_sha256_hex(hex) && names_file(name) {
                return Some(hex.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Parse a coreutils-style `SHA256SUMS` listing; return the hash for
/// `filename`. Line shape: `<64-hex>  <filename>` (second separator may
/// be `*` for binary mode). Lines of any other shape are skipped.
fn lookup_in_sha256sums(body: &str, filename: &str) -> Option<String> {
    for line in body.lines() {
        let Some((hex, rest)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let name = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '*');
        if name == filename && is_sha256_hex(hex) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

const DEFAULT_READ_TIMEOUT_SECS: u64 = 20;
const CONNECT_TIMEOUT_SECS: u64 = 10;
const MAX_REDIRECTS: u32 = 5;

/// The real, blocking HTTP fetcher built on ureq.
pub struct UreqFetcher {
    agent: ureq::Agent,
}

impl UreqFetcher {
    pub fn new(cfg: &Config) -> Self {
        // Internal hosts are in scope (docs/components/upstream-resolver.md),
        // so requests are bounded by time rather than by address.
        let total = std::time::Duration::from_secs(cfg.http_timeout_secs.max(1));
        let agent = system_tls::apply(ureq::AgentBuilder::new())
            .timeout_connect(total.min(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS)))
            .timeout_read(total)
            .timeout(total)
            .redirects(MAX_REDIRECTS)
            .build();
        Self { agent }
    }
}

impl Default for UreqFetcher {
    fn default() -> Self {
        UreqFetcher::new(&Config {
            http_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
            ..Config::default()
        })
    }
}

impl Fetcher for UreqFetcher {
    fn head(&self, url: &str) -> Result<Head, Error> {
        match self.agent.head(url).call() {
            Ok(resp) => Ok(head_from_resp(&resp, true)),
            // Many CDNs reject HEAD (405) while GET works. Fall back to
            // a 1-byte ranged GET rather than report a false miss.
            Err(ureq::Error::Status(405, _)) | Err(ureq::Error::Status(501, _)) => {
                match self.agent.get(url).set("Range", "bytes=0-0").call() {
                    Ok(resp) => Ok(head_from_resp(&resp, true)),
                    Err(ureq::Error::Status(code, resp)) => {
                        Ok(head_from_resp(&resp, false).with_status(code))
                    }
                    Err(e) => Err(Error::Http(e.to_string())),
                }
            }
            Err(ureq::Error::Status(code, resp)) => {
                Ok(head_from_resp(&resp, false).with_status(code))
            }
            Err(e) => Err(Error::Http(e.to_string())),
        }
    }

    fn get_text(&self, url: &str, max_bytes: u64) -> Result<Option<String>, Error> {
        match self.agent.get(url).call() {
            Ok(resp) => {
                let buf = read_capped(resp, url, max_bytes)?;
                let s = String::from_utf8(buf)
                    .map_err(|e| Error::Http(format!("invalid utf-8 from {url}: {e}")))?;
                Ok(Some(s))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(Error::Http(e.to_string())),
        }
    }

    fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, Error> {
        match self.agent.get(url).call() {
            Ok(resp) => Ok(Some(read_capped(resp, url, max_bytes)?)),
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(Error::Http(e.to_string())),
        }
    }
}

// One byte past the cap: truncated integrity material must error, not pass as complete.
fn read_capped(resp: ureq::Response, url: &str, max_bytes: u64) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(Error::Oversize {
            url: url.to_string(),
            limit: max_bytes,
        });
    }
    Ok(buf)
}

impl Head {
    fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

fn head_from_resp(resp: &ureq::Response, exists: bool) -> Head {
    let status = resp.status();
    let content_length = resp
        .header("Content-Length")
        .and_then(|s| s.trim().parse::<u64>().ok());
    Head {
        status,
        exists: exists && (200..400).contains(&status),
        content_length,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeFetcher;
    use uds_http::tiny_http;

    fn cfg() -> Config {
        Config::default()
    }

    fn is_lower_sha256(h: &str) -> bool {
        h.len() == 64 && h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    }

    proptest::proptest! {
        #[test]
        fn checksum_parsers_never_panic_and_yield_lowercase_hex(
            body in "(?s).{0,400}",
            name in "[a-z0-9._/-]{0,20}",
            url in "(?s).{0,80}",
        ) {
            if let Some(h) = lookup_in_sha256sums(&body, &name) {
                proptest::prop_assert!(is_lower_sha256(&h));
            }
            for filename in [None, Some(name.as_str())] {
                if let Some(h) = parse_sidecar_sha256(&body, filename) {
                    proptest::prop_assert!(is_lower_sha256(&h));
                }
            }
            if let Some((parent, file)) = split_url_filename(&url) {
                proptest::prop_assert!(!file.is_empty() && !file.contains('/'));
                proptest::prop_assert!(url.starts_with(&parent));
            }
        }

        #[test]
        fn sha256sums_finds_a_listed_hash(hash in "[0-9a-fA-F]{64}", name in "[a-z0-9._-]{1,20}") {
            let body = format!("junk\n{hash} *{name}\n");
            proptest::prop_assert_eq!(
                lookup_in_sha256sums(&body, &name),
                Some(hash.to_ascii_lowercase())
            );
        }
    }

    #[test]
    fn split_filename_handles_query_and_trailing_slash() {
        assert_eq!(
            split_url_filename("https://h/a/b/f.tar.xz?x=1"),
            Some(("https://h/a/b".into(), "f.tar.xz".into()))
        );
        assert!(split_url_filename("https://h/a/b/").is_none());
    }

    #[test]
    fn parse_sidecar_sha256_finds_bare_and_named() {
        let hash = "a".repeat(64);
        let f = Some("f.tar.xz");
        assert_eq!(parse_sidecar_sha256(&format!("{hash}\n"), f), Some(hash.clone()));
        assert_eq!(parse_sidecar_sha256(&hash, None), Some(hash.clone()));
        assert_eq!(parse_sidecar_sha256(&format!("{hash}  f.tar.xz"), f), Some(hash.clone()));
        assert_eq!(parse_sidecar_sha256(&format!("{hash} *dist/f.tar.xz"), f), Some(hash.clone()));
        assert_eq!(
            parse_sidecar_sha256(&format!("SHA256 (f.tar.xz) = {}", hash.to_uppercase()), f),
            Some(hash.clone())
        );
        assert_eq!(parse_sidecar_sha256("not a hash", f), None);
        assert_eq!(parse_sidecar_sha256("nothash", f), None);
    }

    #[test]
    fn parse_sidecar_sha256_rejects_another_files_hash() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let f = Some("f.tar.xz");
        assert_eq!(parse_sidecar_sha256(&format!("{a}  other.tar.xz"), f), None);
        assert_eq!(parse_sidecar_sha256(&format!("{a}  pref.tar.xz"), f), None);
        assert_eq!(parse_sidecar_sha256(&format!("{a}  f.tar.xz"), None), None);
        let listing = format!("{a}  other.tar.xz\n{b}  f.tar.xz\n");
        assert_eq!(parse_sidecar_sha256(&listing, f), Some(b));
    }

    #[test]
    fn probe_ignores_a_sidecar_naming_another_file() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let f = FakeFetcher::new()
            .with_text("https://h/d/f.tar.xz", "x")
            .with_text("https://h/d/f.tar.xz.sha256", &format!("{a}  g.tar.xz"))
            .with_text("https://h/d/SHA256SUMS", &format!("{b}  f.tar.xz"));
        let r = probe_url(&f, "https://h/d/f.tar.xz", &cfg()).unwrap();
        assert!(r.siblings.sha256_url.is_some());
        assert_eq!(r.sha256, Some(b));
    }

    #[test]
    fn lookup_in_sha256sums_matches_filename_and_skips_comments() {
        let h = "b".repeat(64);
        let body = format!("# header\n\n{h}  f.tar.xz\n{}  other.tar\n", "c".repeat(64));
        assert_eq!(lookup_in_sha256sums(&body, "f.tar.xz"), Some(h));
        assert_eq!(lookup_in_sha256sums(&body, "missing.tar"), None);
    }

    #[test]
    fn lookup_in_sha256sums_survives_odd_lines_and_matches_exactly() {
        let h = "b".repeat(64);
        let body = format!("garbage\r\n{h}  f.tar.xz\r\n");
        assert_eq!(lookup_in_sha256sums(&body, "f.tar.xz"), Some(h.clone()));
        let body = format!("-----BEGIN PGP SIGNED MESSAGE-----\n{h} *f.tar.xz\n");
        assert_eq!(lookup_in_sha256sums(&body, "f.tar.xz"), Some(h.clone()));
        let up = "ABCDEF".repeat(10) + "ABCD";
        let body = format!("{up}  f.tar.xz\n");
        assert_eq!(lookup_in_sha256sums(&body, "f.tar.xz"), Some(up.to_ascii_lowercase()));
        for bad in ["b".repeat(63), "b".repeat(65)] {
            assert_eq!(lookup_in_sha256sums(&format!("{bad}  f.tar.xz\n"), "f.tar.xz"), None);
        }
        let body = format!("{h}  bar-f.tar.xz\n{h}  dir/f.tar.xz\n");
        assert_eq!(lookup_in_sha256sums(&body, "f.tar.xz"), None);
    }

    #[test]
    fn probe_reports_existence_and_no_siblings() {
        let f = FakeFetcher::new().with_text("https://h/f.tar.xz", "tarball-bytes");
        let r = probe_url(&f, "https://h/f.tar.xz", &cfg()).unwrap();
        assert!(r.exists);
        assert_eq!(r.status, 200);
        assert!(r.sha256.is_none());
        assert!(r.siblings.sha256_url.is_none());
        assert!(r.siblings.sig_url.is_none());
    }

    #[test]
    fn probe_finds_sha256_sidecar() {
        let h = "d".repeat(64);
        let f = FakeFetcher::new()
            .with_text("https://h/f.tar.xz", "x")
            .with_text("https://h/f.tar.xz.sha256", &format!("{h}  f.tar.xz"));
        let r = probe_url(&f, "https://h/f.tar.xz", &cfg()).unwrap();
        assert_eq!(r.sha256.as_deref(), Some(h.as_str()));
        assert_eq!(
            r.siblings.sha256_url.as_deref(),
            Some("https://h/f.tar.xz.sha256")
        );
    }

    #[test]
    fn probe_falls_back_to_sha256sums_listing() {
        let h = "e".repeat(64);
        let f = FakeFetcher::new()
            .with_text("https://h/d/f.tar.xz", "x")
            .with_text("https://h/d/SHA256SUMS", &format!("{h}  f.tar.xz"));
        let r = probe_url(&f, "https://h/d/f.tar.xz", &cfg()).unwrap();
        assert_eq!(r.sha256.as_deref(), Some(h.as_str()));
        assert_eq!(
            r.siblings.sha256sums_url.as_deref(),
            Some("https://h/d/SHA256SUMS")
        );
    }

    #[test]
    fn probe_falls_back_to_lowercase_sha256sums() {
        let h = "e".repeat(64);
        let f = FakeFetcher::new()
            .with_text("https://h/d/f.tar.xz", "x")
            .with_text("https://h/d/sha256sums", &format!("{h}  f.tar.xz"));
        let r = probe_url(&f, "https://h/d/f.tar.xz", &cfg()).unwrap();
        assert_eq!(r.sha256.as_deref(), Some(h.as_str()));
        assert_eq!(
            r.siblings.sha256sums_url.as_deref(),
            Some("https://h/d/sha256sums")
        );

        let f = f.with_text("https://h/d/SHA256SUMS", &format!("{}  f.tar.xz", "a".repeat(64)));
        let r = probe_url(&f, "https://h/d/f.tar.xz", &cfg()).unwrap();
        assert_eq!(
            r.siblings.sha256sums_url.as_deref(),
            Some("https://h/d/SHA256SUMS")
        );
        assert_eq!(r.sha256, Some("a".repeat(64)));
    }

    #[test]
    fn probe_detects_detached_sig() {
        let f = FakeFetcher::new()
            .with_text("https://h/f.tar.xz", "x")
            .with_text("https://h/f.tar.xz.sig", "sig-bytes");
        let r = probe_url(&f, "https://h/f.tar.xz", &cfg()).unwrap();
        assert_eq!(
            r.siblings.sig_url.as_deref(),
            Some("https://h/f.tar.xz.sig")
        );
    }

    #[test]
    fn probe_detects_asc_when_no_sig() {
        let f = FakeFetcher::new()
            .with_text("https://h/f.tar.gz", "x")
            .with_text("https://h/f.tar.gz.asc", "sig-bytes");
        let r = probe_url(&f, "https://h/f.tar.gz", &cfg()).unwrap();
        assert_eq!(
            r.siblings.sig_url.as_deref(),
            Some("https://h/f.tar.gz.asc")
        );
    }

    #[test]
    fn decompressed_tar_sign_url_strips_compression_suffix() {
        assert_eq!(
            decompressed_tar_sign_url("https://k/linux-6.1.tar.xz"),
            Some("https://k/linux-6.1.tar.sign".to_string())
        );
        assert_eq!(
            decompressed_tar_sign_url("https://k/linux-6.1.tar.gz"),
            Some("https://k/linux-6.1.tar.sign".to_string())
        );
        assert_eq!(decompressed_tar_sign_url("https://k/linux-6.1.zip"), None);
    }

    #[test]
    fn probe_falls_back_to_kernel_org_tar_sign_when_no_sig_or_asc() {
        let f = FakeFetcher::new()
            .with_text("https://k/f.tar.xz", "x")
            .with_text("https://k/f.tar.sign", "sig-bytes");
        let r = probe_url(&f, "https://k/f.tar.xz", &cfg()).unwrap();
        assert_eq!(r.siblings.sig_url.as_deref(), Some("https://k/f.tar.sign"));
    }

    #[test]
    fn probe_prefers_sig_over_kernel_org_tar_sign() {
        let f = FakeFetcher::new()
            .with_text("https://k/f.tar.xz", "x")
            .with_text("https://k/f.tar.xz.sig", "real-sig")
            .with_text("https://k/f.tar.sign", "decoy-sig");
        let r = probe_url(&f, "https://k/f.tar.xz", &cfg()).unwrap();
        assert_eq!(
            r.siblings.sig_url.as_deref(),
            Some("https://k/f.tar.xz.sig")
        );
    }

    #[test]
    fn probe_missing_url_reports_not_exists() {
        let f = FakeFetcher::new();
        let r = probe_url(&f, "https://h/gone.tar.xz", &cfg()).unwrap();
        assert!(!r.exists);
        assert_eq!(r.status, 404);
    }

    // ---- real UreqFetcher against an in-process loopback server ----

    fn spawn_server() -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let is_head = matches!(req.method(), tiny_http::Method::Head);
                let url = req.url().to_string();
                let (status, body): (u16, &str) = if url.ends_with("/needs-get") {
                    if is_head { (405, "") } else { (200, "data") }
                } else if url.ends_with(".sha256") {
                    (
                        200,
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  f.tar.xz",
                    )
                } else if url.ends_with(".sig") {
                    (200, "sig-bytes")
                } else if url.ends_with("/f.tar.xz") {
                    (200, "tarball-bytes")
                } else {
                    (404, "nope")
                };
                let data = if is_head {
                    String::new()
                } else {
                    body.to_string()
                };
                let _ =
                    req.respond(tiny_http::Response::from_string(data).with_status_code(status));
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn ureq_probe_real_server_finds_sidecar_and_sig() {
        let base = spawn_server();
        let f = UreqFetcher::default();
        let r = probe_url(&f, &format!("{base}/f.tar.xz"), &cfg()).unwrap();
        assert!(r.exists);
        assert_eq!(r.status, 200);
        assert_eq!(r.sha256.as_deref(), Some(&"a".repeat(64)[..]));
        assert!(r.siblings.sig_url.is_some());
    }

    /// A server that trickles one byte at a time never trips the read
    /// timeout; the overall deadline still frees the worker.
    #[test]
    fn ureq_gives_up_on_a_trickling_server_at_the_overall_deadline() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 1024]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
            for _ in 0..100 {
                if s.write_all(b"a").is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
        let f = UreqFetcher::new(&Config {
            http_timeout_secs: 1,
            ..Config::default()
        });
        let started = std::time::Instant::now();
        let r = f.get_text(&format!("http://127.0.0.1:{port}/f.tar.xz.sha256"), 1 << 20);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(!matches!(r, Ok(Some(ref t)) if t.len() == 100000), "{r:?}");
    }

    #[test]
    fn ureq_probe_treats_refused_sidecars_as_absent() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let url = req.url().to_string();
                let status = if url.ends_with(".sha256") {
                    403
                } else if url.ends_with("/SHA256SUMS") {
                    500
                } else if url.ends_with("/f.tar.xz") {
                    200
                } else {
                    404
                };
                let resp = tiny_http::Response::from_string("x").with_status_code(status);
                let _ = req.respond(resp);
            }
        });
        let f = UreqFetcher::default();
        let r = probe_url(&f, &format!("http://127.0.0.1:{port}/f.tar.xz"), &cfg()).unwrap();
        assert!(r.exists);
        assert!(r.sha256.is_none());
        assert!(r.siblings.sha256_url.is_none());
        assert!(r.siblings.sha256sums_url.is_none());
    }

    #[test]
    fn probe_still_fails_on_an_oversize_sidecar() {
        let f = FakeFetcher::new()
            .with_text("https://h/f.tar.xz", "x")
            .with_text("https://h/f.tar.xz.sha256", &"a".repeat(64));
        let small = Config {
            max_sidecar_bytes: 8,
            ..Config::default()
        };
        let e = probe_url(&f, "https://h/f.tar.xz", &small).unwrap_err();
        assert!(matches!(e, Error::Oversize { .. }), "{e:?}");
    }

    #[test]
    fn head_from_resp_needs_both_a_success_call_and_a_2xx_3xx_status() {
        let resp = |status| ureq::Response::new(status, "x", "").unwrap();
        assert!(head_from_resp(&resp(200), true).exists);
        assert!(head_from_resp(&resp(304), true).exists);
        assert!(!head_from_resp(&resp(200), false).exists);
        assert!(!head_from_resp(&resp(404), true).exists);
        assert!(!head_from_resp(&resp(101), true).exists);
    }

    #[test]
    fn ureq_head_falls_back_to_get_on_405() {
        let base = spawn_server();
        let f = UreqFetcher::default();
        let h = f.head(&format!("{base}/needs-get")).unwrap();
        assert!(h.exists);
        assert_eq!(h.status, 200);
    }

    #[test]
    fn ureq_oversize_body_errors_not_truncates() {
        let base = spawn_server();
        let f = UreqFetcher::default();
        // /f.tar.xz serves "tarball-bytes" (13 bytes); cap at 5.
        let url = format!("{base}/f.tar.xz");
        let e = f.get_bytes(&url, 5).expect_err("oversize body must error");
        assert!(matches!(e, Error::Oversize { limit: 5, .. }), "{e:?}");
        let e = f.get_text(&url, 5).expect_err("oversize text must error");
        assert!(matches!(e, Error::Oversize { limit: 5, .. }), "{e:?}");
        // At/under the cap it still succeeds.
        assert_eq!(
            f.get_bytes(&url, 13).unwrap().unwrap(),
            b"tarball-bytes"
        );
    }

    #[test]
    fn ureq_missing_is_not_found() {
        let base = spawn_server();
        let f = UreqFetcher::default();
        assert!(f.get_text(&format!("{base}/gone"), 4096).unwrap().is_none());
        assert!(
            f.get_bytes(&format!("{base}/gone"), 4096)
                .unwrap()
                .is_none()
        );
        assert!(!f.head(&format!("{base}/gone")).unwrap().exists);
    }
}
