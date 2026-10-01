use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::sources::{Source, SourceOrigin, SourcesToml};

/// On-disk path for the content-addressed archive cache.
///
/// Layout mirrors the repo-server `data/<sha[:2]>/<sha[2:4]>/<sha>`
/// shape from `docs/ARCHITECTURE.md` minus the `data/` prefix (the
/// cache root is itself the data dir): two-level sharding to prevent
/// flat-dir blowup at scale, content-addressed so identical bytes
/// dedupe across upstreams and across re-runs.
///
/// Fails closed via `repo_layout::is_valid_sha256_hex`: a short,
/// mixed-case, or non-hex sha is an error, never a panicking slice
/// or a malformed path.
pub fn cache_path(cache_root: &Path, sha256: &str) -> Result<PathBuf, Error> {
    if !repo_layout::is_valid_sha256_hex(sha256) {
        return Err(Error::CacheShaInvalid {
            sha256: sha256.to_string(),
        });
    }
    Ok(cache_root
        .join(&sha256[..2])
        .join(&sha256[2..4])
        .join(sha256))
}

/// Hash the file at `path` with sha256 and compare to `expected`.
///
/// Streams the file in 64 KiB chunks so multi-GiB tarballs hash
/// without buffering. `expected` is taken verbatim; recipe.toml
/// `[[source]].sha256` parsing already enforced lowercase-hex
/// 64-char shape, so this function is allowed to assume it.
pub fn verify(path: &Path, expected: &str) -> Result<(), Error> {
    let mut f = fs::File::open(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|source| Error::Read {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err(Error::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

/// Fetch one source, cache-first.
///
/// If the cache already holds a verifying copy, returns its path
/// without making a network call. If the cached copy fails
/// verification it is treated as corrupted -- the cache file is
/// removed and the fetch falls through to a fresh download. A
/// successful download is written to a tempfile in the cache shard,
/// hash-verified, and atomically renamed into the canonical
/// `cache_path` location.
///
/// Only remote sources are fetchable; an in-tree source reaching
/// here (it never should -- the pipeline copies those directly) is a
/// caller bug and surfaces as `Error::SourcesLocIncomplete`.
///
/// Network access happens via `ureq::get(url).call()` followed by a
/// streaming copy into the tempfile; the body is hashed on the way
/// past so the verify-after-download pass is the same code path
/// used for cache validation.
pub fn fetch(source: &Source, cache_root: &Path) -> Result<PathBuf, Error> {
    fetch_with(source, cache_root, fetch_max_bytes(), FETCH_READ_TIMEOUT)
}

fn fetch_with(
    source: &Source,
    cache_root: &Path,
    max: u64,
    read_timeout: Duration,
) -> Result<PathBuf, Error> {
    let target = cache_path(cache_root, &source.sha256)?;

    if target.exists() {
        match verify(&target, &source.sha256) {
            Ok(()) => return Ok(target),
            Err(Error::Sha256Mismatch { .. }) => {
                // Corrupt cached entry -- discard and re-download.
                let _ = fs::remove_file(&target);
            }
            Err(e) => return Err(e),
        }
    }

    let shard = target.parent().expect("cache_path has two parents");
    fs::create_dir_all(shard).map_err(|source| Error::Io {
        op: "create",
        path: shard.to_path_buf(),
        source,
    })?;

    let url = match &source.origin {
        SourceOrigin::Remote { url } => url,
        SourceOrigin::InTree { .. } => {
            return Err(Error::SourcesLocIncomplete {
                name: source.name.clone(),
            });
        }
    };
    // Unique per fetch: concurrent workers sharing a cache must not truncate each other's partial.
    let tmp = shard.join(format!(
        "{}.{}.{}.partial",
        source.sha256,
        std::process::id(),
        PARTIAL_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    download_to(url, &tmp, max, read_timeout)?;
    verify(&tmp, &source.sha256).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    fs::rename(&tmp, &target).map_err(|src| {
        let _ = fs::remove_file(&tmp);
        Error::Io {
            op: "rename",
            path: tmp.clone(),
            source: src,
        }
    })?;

    Ok(target)
}

/// Fetch every source in a `SourcesToml`. Preserves order so the
/// caller's unpack pass mirrors the sources-file ordering.
pub fn fetch_all(
    sources: &SourcesToml,
    cache_root: &Path,
) -> Result<Vec<(Source, PathBuf)>, Error> {
    let mut out = Vec::with_capacity(sources.sources.len());
    for s in &sources.sources {
        let path = fetch(s, cache_root)?;
        out.push((s.clone(), path));
    }
    Ok(out)
}

/// Default cap on a single fetched body: 1 GiB. The body is
/// hash-pinned, so this is an availability guard, not an integrity one:
/// a recipe URL that redirects to an attacker-influenced host or returns
/// an enormous body must not fill the cache disk before the post-
/// download hash check runs (see the work-dir disk-full hazard). Large
/// legitimate source drops -- a browser-engine tree carved from a vendor
/// tarball runs into the hundreds of MiB -- must clear it unaided, so the
/// floor is 1 GiB; the rarer upstream past that raises the env override.
const DEFAULT_FETCH_MAX_BYTES: u64 = 1024 * 1024 * 1024;

// A stalled body must fail the fetch rather than hold the build slot forever; slow-but-moving links still pass.
const FETCH_READ_TIMEOUT: Duration = Duration::from_secs(60);
const FETCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

static PARTIAL_SEQ: AtomicU64 = AtomicU64::new(0);

/// The fetch body cap, overridable via `UR_FETCH_MAX_BYTES` for the
/// rare upstream that ships a larger source drop. 99% of packages never
/// need it; a malformed or zero value falls back to the default. Reading
/// env here is safe for reproducibility -- the cap only gates failure,
/// it never changes the output bytes.
fn fetch_max_bytes() -> u64 {
    parse_fetch_max(std::env::var("UR_FETCH_MAX_BYTES").ok())
}

/// Pure cap resolution, split out from the env read so it is testable
/// without mutating process-global state: a missing, unparseable, or
/// zero value falls back to the default.
fn parse_fetch_max(raw: Option<String>) -> u64 {
    raw.and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_FETCH_MAX_BYTES)
}

/// Copy `reader` into `writer`, reading at most `max + 1` bytes so an
/// over-limit body is detectable. Returns the number of bytes copied;
/// the caller treats `> max` as an overflow.
fn copy_capped(mut reader: impl Read, mut writer: impl Write, max: u64) -> io::Result<u64> {
    io::copy(
        &mut reader.by_ref().take(max.saturating_add(1)),
        &mut writer,
    )
}

/// True when a server-declared `Content-Length` already exceeds the cap.
/// A missing, blank, or unparseable header is not decisive -- the
/// streaming `copy_capped` cap stays the backstop -- so those cases return
/// false and let the download proceed. Split out from the socket read so
/// the over-cap short-circuit is unit-testable. This is what stops a
/// permanently-over-cap source (its length is deterministic) from
/// re-downloading the whole body on every retry: once the server declares
/// the size, a re-fetch costs only the response headers.
fn declared_len_exceeds(content_length: Option<&str>, max: u64) -> bool {
    content_length
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_some_and(|len| len > max)
}

fn download_to(url: &str, dest: &Path, max: u64, read_timeout: Duration) -> Result<(), Error> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(FETCH_CONNECT_TIMEOUT)
        .timeout_read(read_timeout)
        .build();
    let resp = agent.get(url).call().map_err(|e| Error::FetchHttp {
        url: url.to_string(),
        message: e.to_string(),
    })?;
    // Reject before streaming a single body byte when the server already
    // declares an over-cap length. The cap failure is deterministic for a
    // given URL, so retrying never helps; short-circuiting here keeps a
    // doomed re-fetch from copying max+1 bytes (now up to 1 GiB) each time.
    if declared_len_exceeds(resp.header("Content-Length"), max) {
        return Err(Error::FetchTooLarge {
            url: url.to_string(),
            limit: max,
        });
    }
    let reader = resp.into_reader();
    let mut file = fs::File::create(dest).map_err(|source| Error::Io {
        op: "create",
        path: dest.to_path_buf(),
        source,
    })?;
    let copied = copy_capped(reader, &mut file, max).and_then(|n| file.flush().map(|()| n));
    drop(file);
    let copied = copied.map_err(|source| {
        let _ = fs::remove_file(dest);
        Error::Io {
            op: "download",
            path: dest.to_path_buf(),
            source,
        }
    })?;
    if copied > max {
        let _ = fs::remove_file(dest);
        return Err(Error::FetchTooLarge {
            url: url.to_string(),
            limit: max,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_bytes(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = fs::File::create(path).unwrap();
        f.write_all(data).unwrap();
    }

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    #[test]
    fn copy_capped_stops_one_past_the_limit() {
        // A body larger than the cap copies exactly max+1 bytes (the
        // detectable overflow); download_to treats copied > max as
        // FetchTooLarge.
        let body = vec![0xABu8; 1000];
        let mut out = Vec::new();
        let copied = copy_capped(&body[..], &mut out, 100).unwrap();
        assert_eq!(copied, 101);
        assert_eq!(out.len(), 101);
    }

    #[test]
    fn copy_capped_passes_bodies_within_the_limit() {
        let body = vec![0xABu8; 100];
        let mut out = Vec::new();
        let copied = copy_capped(&body[..], &mut out, 256).unwrap();
        assert_eq!(copied, 100);
        assert!(copied <= 256);
    }

    #[test]
    fn fetch_max_bytes_defaults_when_unset() {
        // Env is process-global; only assert the default when the knob
        // is absent so the test does not race a value another test set.
        if std::env::var_os("UR_FETCH_MAX_BYTES").is_none() {
            assert_eq!(super::fetch_max_bytes(), super::DEFAULT_FETCH_MAX_BYTES);
        }
    }

    #[test]
    fn parse_fetch_max_resolves_overrides_and_falls_back() {
        // Default floor pinned to its literal value so a mutation of the
        // 1024 * 1024 * 1024 product can't move test and code together.
        assert_eq!(super::parse_fetch_max(None), 1_073_741_824);
        assert_eq!(super::parse_fetch_max(Some("not-a-number".into())), 1_073_741_824);
        // Zero is rejected by the `> 0` filter and falls back.
        assert_eq!(super::parse_fetch_max(Some("0".into())), 1_073_741_824);
        // A valid positive override is taken verbatim.
        assert_eq!(super::parse_fetch_max(Some("5".into())), 5);
        assert_eq!(super::parse_fetch_max(Some("1048576".into())), 1_048_576);
    }

    #[test]
    fn declared_len_exceeds_only_on_a_parseable_over_cap_length() {
        // Over the cap -> reject up front (the doomed-retry short-circuit).
        assert!(super::declared_len_exceeds(Some("1025"), 1024));
        assert!(super::declared_len_exceeds(Some(" 2048 "), 1024));
        // At or under the cap -> proceed to stream.
        assert!(!super::declared_len_exceeds(Some("1024"), 1024));
        assert!(!super::declared_len_exceeds(Some("512"), 1024));
        // Absent / blank / unparseable -> not decisive; copy_capped backstops.
        assert!(!super::declared_len_exceeds(None, 1024));
        assert!(!super::declared_len_exceeds(Some(""), 1024));
        assert!(!super::declared_len_exceeds(Some("not-a-number"), 1024));
    }

    #[test]
    fn cache_path_layout_is_sharded() {
        let sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let p = cache_path(Path::new("/cache"), sha).unwrap();
        assert_eq!(p, Path::new("/cache/ab/cd").join(sha));
    }

    #[test]
    fn cache_path_rejects_malformed_sha_fail_closed() {
        let sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        for bad in ["", "a", "ab", &sha[..63], &sha.to_uppercase(), "zz"] {
            match cache_path(Path::new("/cache"), bad) {
                Err(Error::CacheShaInvalid { sha256 }) => assert_eq!(sha256, *bad),
                other => panic!("expected CacheShaInvalid for {bad:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn fetch_rejects_malformed_sha_before_any_io() {
        let tmp = tempdir().unwrap();
        let src = Source {
            name: "main".into(),
            sha256: "not-a-sha".into(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Remote {
                url: "https://example.invalid/never-called".into(),
            },
        };
        match fetch(&src, tmp.path()) {
            Err(Error::CacheShaInvalid { sha256 }) => assert_eq!(sha256, "not-a-sha"),
            other => panic!("expected CacheShaInvalid, got {other:?}"),
        }
        // Nothing was created under the cache root.
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
    }

    #[test]
    fn verify_accepts_matching_file() {
        let tmp = tempdir().unwrap();
        let data = b"the quick brown fox";
        let p = tmp.path().join("blob");
        write_bytes(&p, data);
        verify(&p, &sha256_hex(data)).unwrap();
    }

    #[test]
    fn verify_rejects_mismatch() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("blob");
        write_bytes(&p, b"actual contents");
        let wrong = sha256_hex(b"different contents");
        match verify(&p, &wrong) {
            Err(Error::Sha256Mismatch {
                path,
                expected,
                actual,
            }) => {
                assert_eq!(path, p);
                assert_eq!(expected, wrong);
                assert_ne!(actual, wrong);
                assert_eq!(actual.len(), 64);
            }
            other => panic!("expected mismatch, got {other:?}"),
        }
    }

    #[test]
    fn verify_missing_file_errors() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("nope");
        match verify(&p, &sha256_hex(b"x")) {
            Err(Error::Read { path, .. }) => assert_eq!(path, p),
            other => panic!("expected Read error, got {other:?}"),
        }
    }

    #[test]
    fn verify_streams_multi_chunk_files() {
        // Larger than the 64 KiB read buffer so the streaming loop
        // is exercised more than once.
        let tmp = tempdir().unwrap();
        let data = vec![0xa5u8; 200 * 1024];
        let p = tmp.path().join("blob");
        write_bytes(&p, &data);
        verify(&p, &sha256_hex(&data)).unwrap();
    }

    #[test]
    fn fetch_returns_cached_path_when_present_and_valid() {
        let tmp = tempdir().unwrap();
        let data = b"already-here";
        let sha = sha256_hex(data);
        let cached = cache_path(tmp.path(), &sha).unwrap();
        write_bytes(&cached, data);

        let src = Source {
            name: "main".into(),
            sha256: sha.clone(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Remote {
                url: "https://example.invalid/should-not-be-called".into(),
            },
        };

        let p = fetch(&src, tmp.path()).unwrap();
        assert_eq!(p, cached);
    }

    #[test]
    fn fetch_treats_corrupt_cache_as_missing_but_does_not_silently_succeed() {
        // Pre-populate the canonical cache path with wrong-byte
        // content. Without network, fetch() should attempt a
        // download to the unreachable URL and surface FetchHttp --
        // proving the corrupt cache was discarded rather than
        // silently returned.
        let tmp = tempdir().unwrap();
        let data = b"the-real-bytes";
        let sha = sha256_hex(data);
        let cached = cache_path(tmp.path(), &sha).unwrap();
        write_bytes(&cached, b"corrupted");

        let src = Source {
            name: "main".into(),
            sha256: sha,
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Remote {
                url: "https://127.0.0.1:1/will-fail".into(),
            },
        };

        match fetch(&src, tmp.path()) {
            Err(Error::FetchHttp { url, .. }) => {
                assert!(url.contains("127.0.0.1"));
            }
            other => panic!("expected FetchHttp, got {other:?}"),
        }
        // The corrupt cached file must have been removed.
        assert!(!cached.exists());
    }

    #[test]
    fn fetch_all_preserves_order_and_uses_cache() {
        let tmp = tempdir().unwrap();
        let a = b"alpha";
        let b = b"beta";
        let sha_a = sha256_hex(a);
        let sha_b = sha256_hex(b);
        write_bytes(&cache_path(tmp.path(), &sha_a).unwrap(), a);
        write_bytes(&cache_path(tmp.path(), &sha_b).unwrap(), b);

        let sources = SourcesToml {
            sources: vec![
                Source {
                    name: "first".into(),
                    sha256: sha_a.clone(),
                    unpack_to: PathBuf::from("."),
                    origin: SourceOrigin::Remote {
                        url: "https://example.invalid/a".into(),
                    },
                },
                Source {
                    name: "second".into(),
                    sha256: sha_b.clone(),
                    unpack_to: PathBuf::from("vendor/b"),
                    origin: SourceOrigin::Remote {
                        url: "https://example.invalid/b".into(),
                    },
                },
            ],
        };

        let out = fetch_all(&sources, tmp.path()).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0.name, "first");
        assert_eq!(out[1].0.name, "second");
        assert_eq!(out[0].1, cache_path(tmp.path(), &sha_a).unwrap());
        assert_eq!(out[1].1, cache_path(tmp.path(), &sha_b).unwrap());
    }

    fn serve(conns: usize, response: Vec<u8>, hold: Duration) -> String {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..conns {
                let Ok((mut s, _)) = listener.accept() else { return };
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                    req.push(b[0]);
                }
                let _ = s.write_all(&response);
                std::thread::sleep(hold);
            }
        });
        format!("http://127.0.0.1:{port}/src.tar.gz")
    }

    fn ok_response(body: &[u8]) -> Vec<u8> {
        let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
            .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn remote(sha: &str, url: String) -> Source {
        Source {
            name: "main".into(),
            sha256: sha.into(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Remote { url },
        }
    }

    fn partials(cache: &Path) -> Vec<PathBuf> {
        fn walk(d: &Path, out: &mut Vec<PathBuf>) {
            for e in fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.to_string_lossy().ends_with(".partial") {
                    out.push(p);
                }
            }
        }
        let mut out = Vec::new();
        walk(cache, &mut out);
        out
    }

    const T: Duration = Duration::from_secs(10);

    #[test]
    fn fetch_downloads_verifies_and_caches_without_leaving_a_partial() {
        let tmp = tempdir().unwrap();
        let body = b"tarball bytes";
        let sha = sha256_hex(body);
        let url = serve(1, ok_response(body), Duration::ZERO);
        let p = fetch_with(&remote(&sha, url), tmp.path(), 1024, T).unwrap();
        assert_eq!(p, cache_path(tmp.path(), &sha).unwrap());
        assert_eq!(fs::read(&p).unwrap(), body);
        assert!(partials(tmp.path()).is_empty());
    }

    #[test]
    fn fetch_sha_mismatch_removes_the_partial() {
        let tmp = tempdir().unwrap();
        let url = serve(1, ok_response(b"evil"), Duration::ZERO);
        let sha = sha256_hex(b"good");
        match fetch_with(&remote(&sha, url), tmp.path(), 1024, T) {
            Err(Error::Sha256Mismatch { .. }) => {}
            other => panic!("expected Sha256Mismatch, got {other:?}"),
        }
        assert!(partials(tmp.path()).is_empty());
        assert!(!cache_path(tmp.path(), &sha).unwrap().exists());
    }

    #[test]
    fn fetch_rejects_a_declared_over_cap_length_before_writing() {
        let tmp = tempdir().unwrap();
        let url = serve(1, ok_response(&[7u8; 64]), Duration::ZERO);
        match fetch_with(&remote(&sha256_hex(b"x"), url), tmp.path(), 16, T) {
            Err(Error::FetchTooLarge { limit: 16, .. }) => {}
            other => panic!("expected FetchTooLarge, got {other:?}"),
        }
        assert!(partials(tmp.path()).is_empty());
    }

    #[test]
    fn fetch_removes_a_streamed_over_cap_body() {
        let tmp = tempdir().unwrap();
        let mut resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n40\r\n".to_vec();
        resp.extend_from_slice(&[7u8; 64]);
        resp.extend_from_slice(b"\r\n0\r\n\r\n");
        let url = serve(1, resp, Duration::ZERO);
        match fetch_with(&remote(&sha256_hex(b"x"), url), tmp.path(), 16, T) {
            Err(Error::FetchTooLarge { limit: 16, .. }) => {}
            other => panic!("expected FetchTooLarge, got {other:?}"),
        }
        assert!(partials(tmp.path()).is_empty());
    }

    #[test]
    fn fetch_reports_an_http_error_status() {
        let tmp = tempdir().unwrap();
        let url = serve(
            1,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            Duration::ZERO,
        );
        match fetch_with(&remote(&sha256_hex(b"x"), url), tmp.path(), 1024, T) {
            Err(Error::FetchHttp { message, .. }) => assert!(message.contains("404"), "{message}"),
            other => panic!("expected FetchHttp, got {other:?}"),
        }
    }

    #[test]
    fn fetch_refuses_an_in_tree_source() {
        let tmp = tempdir().unwrap();
        let src = Source {
            name: "vendored".into(),
            sha256: sha256_hex(b"x"),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::InTree { path: PathBuf::from("vendor.tar") },
        };
        match fetch_with(&src, tmp.path(), 1024, T) {
            Err(Error::SourcesLocIncomplete { name }) => assert_eq!(name, "vendored"),
            other => panic!("expected SourcesLocIncomplete, got {other:?}"),
        }
    }

    #[test]
    fn fetch_times_out_on_a_stalled_body_and_removes_the_partial() {
        let tmp = tempdir().unwrap();
        let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec();
        resp.extend_from_slice(&[1u8; 10]);
        let url = serve(1, resp, Duration::from_secs(5));
        let started = std::time::Instant::now();
        match fetch_with(&remote(&sha256_hex(b"x"), url), tmp.path(), 1024, Duration::from_millis(200)) {
            Err(Error::Io { op: "download", .. }) => {}
            other => panic!("expected a download Io error, got {other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(partials(tmp.path()).is_empty());
    }

    #[test]
    fn fetch_truncated_body_removes_the_partial() {
        let tmp = tempdir().unwrap();
        let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".to_vec();
        resp.extend_from_slice(&[1u8; 10]);
        let url = serve(1, resp, Duration::ZERO);
        assert!(fetch_with(&remote(&sha256_hex(b"x"), url), tmp.path(), 1024, T).is_err());
        assert!(partials(tmp.path()).is_empty());
    }

    #[test]
    fn concurrent_fetches_of_one_sha_both_succeed() {
        let tmp = tempdir().unwrap();
        let body = vec![9u8; 256 * 1024];
        let sha = sha256_hex(&body);
        let url = serve(2, ok_response(&body), Duration::ZERO);
        let cache = tmp.path().to_path_buf();
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let (src, cache) = (remote(&sha, url.clone()), cache.clone());
                std::thread::spawn(move || fetch_with(&src, &cache, 1 << 20, T))
            })
            .collect();
        for h in handles {
            h.join().unwrap().unwrap();
        }
        assert!(partials(tmp.path()).is_empty());
        verify(&cache_path(tmp.path(), &sha).unwrap(), &sha).unwrap();
    }

    #[test]
    fn a_failed_create_says_create_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let sha = sha256_hex(b"x");
        let shard = cache_path(tmp.path(), &sha).unwrap().parent().unwrap().to_path_buf();
        fs::create_dir_all(&shard).unwrap();
        fs::set_permissions(&shard, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::File::create(shard.join("probe")).is_ok() {
            return;
        }
        let url = serve(1, ok_response(b"x"), Duration::ZERO);
        let err = fetch_with(&remote(&sha, url), tmp.path(), 1024, T).unwrap_err();
        fs::set_permissions(&shard, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(err, Error::Io { op: "create", .. }), "{err:?}");
        assert!(err.to_string().starts_with("create "), "{err}");
    }
}
