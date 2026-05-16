//! HTTP source fetch + sha256 verify + archive extract for the
//! worker pipeline. Today the worker doesn't yet consume the
//! fetched source tree (the build phase is the next chunk), so
//! fetch is gated by [`crate::config::Config::worker_fetch_sources`]
//! -- default `false` so demo tests don't try to hit network URLs
//! in fixture recipes.
//!
//! Archive handling delegates to `autobuilder_core::unpack`, which
//! already covers tar.gz / tar.xz / tar.bz2 / tar.zst / zip via
//! magic-byte format detection. The runner side only owns the
//! HTTP transport and the working-directory layout.
//!
//! Per source in `sources.toml`:
//!
//! 1. `ureq::get(url).call()` -> response body bytes.
//! 2. SHA-256 over the bytes; compare to the declared `sha256`.
//!    Mismatch is [`Error::Publish`] with the URL + both hashes.
//! 3. Write bytes to `<working_dir>/.fetched/<sha>` (content-
//!    addressed temp file; idempotent if the same blob is needed
//!    twice across a run).
//! 4. `autobuilder_core::unpack` into `<working_dir>/<unpack_to>`.

use std::fs;
use std::io::Read;
use std::path::Path;

use autobuilder_core::UpstreamTree;
use sha2::{Digest, Sha256};

use crate::Error;

/// HTTP read timeout. ureq blocks the thread per request; keep this
/// reasonable for large source tarballs (typical autotools tarball
/// is 1-50 MB).
const HTTP_TIMEOUT_SECS: u64 = 120;

/// Per-source body size cap. Protects against unexpectedly enormous
/// URLs and against sha-mismatch DoS by a malicious upstream. Real
/// tarballs are well under this; adjust if a recipe ever needs more.
const MAX_BODY_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

/// Fetch every source in `tree`, verify sha256, unpack into
/// `<working_dir>/<unpack_to>`. Returns the list of (source-name,
/// unpacked-path) pairs the build pipeline can consume next.
pub fn fetch_all(tree: &UpstreamTree, working_dir: &Path) -> Result<Vec<FetchedSource>, Error> {
    let cache_dir = working_dir.join(".fetched");
    fs::create_dir_all(&cache_dir).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", cache_dir.display()),
    })?;

    let mut out = Vec::with_capacity(tree.sources.sources.len());
    for src in &tree.sources.sources {
        let bytes = http_fetch(&src.url)?;
        verify_sha256(&bytes, &src.sha256, &src.url)?;

        let cached = cache_dir.join(&src.sha256);
        if !cached.exists() {
            atomic_write_bytes(&cached, &bytes)?;
        }

        let unpack_target = working_dir.join(&src.unpack_to);
        fs::create_dir_all(&unpack_target).map_err(|e| Error::Publish {
            message: format!("mkdir {}: {e}", unpack_target.display()),
        })?;
        autobuilder_core::unpack(&cached, &unpack_target).map_err(|e| Error::Publish {
            message: format!("unpack {} into {}: {e}", src.url, unpack_target.display()),
        })?;

        out.push(FetchedSource {
            name: src.name.clone(),
            url: src.url.clone(),
            sha256: src.sha256.clone(),
            unpacked_at: unpack_target,
        });
    }
    Ok(out)
}

/// One source after a successful fetch + verify + unpack.
#[derive(Debug, Clone)]
pub struct FetchedSource {
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub unpacked_at: std::path::PathBuf,
}

fn http_fetch(url: &str) -> Result<Vec<u8>, Error> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build();
    let response = agent
        .get(url)
        .call()
        .map_err(|e| Error::Publish {
            message: format!("HTTP GET {url}: {e}"),
        })?;
    let mut reader = response.into_reader().take(MAX_BODY_BYTES);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).map_err(|e| Error::Publish {
        message: format!("read response body {url}: {e}"),
    })?;
    Ok(buf)
}

/// Verify a downloaded body's SHA-256 matches the declared hex.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str, context: &str) -> Result<(), Error> {
    let computed = sha256_hex(bytes);
    if computed.eq_ignore_ascii_case(expected_hex) {
        return Ok(());
    }
    Err(Error::Publish {
        message: format!(
            "sha256 mismatch for {context}: declared {expected_hex}, computed {computed}"
        ),
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let parent = path.parent().ok_or_else(|| Error::Publish {
        message: format!("path has no parent: {}", path.display()),
    })?;
    fs::create_dir_all(parent).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", parent.display()),
    })?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| Error::Publish {
        message: format!("write {}: {e}", tmp.display()),
    })?;
    fs::rename(&tmp, path).map_err(|e| Error::Publish {
        message: format!("rename {} -> {}: {e}", tmp.display(), path.display()),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_sha256_accepts_correct_hash() {
        let bytes = b"hello world";
        let mut h = Sha256::new();
        h.update(bytes);
        let expected = hex::encode(h.finalize());
        verify_sha256(bytes, &expected, "test").expect("ok");
    }

    #[test]
    fn verify_sha256_rejects_wrong_hash() {
        let err = verify_sha256(b"hello", &"0".repeat(64), "test").expect_err("mismatch");
        assert!(
            matches!(&err, Error::Publish { message } if message.contains("sha256 mismatch")),
            "{err:?}"
        );
    }

    #[test]
    fn verify_sha256_is_case_insensitive() {
        let bytes = b"x";
        let mut h = Sha256::new();
        h.update(bytes);
        let expected = hex::encode(h.finalize());
        // Uppercase the expected hash; the verifier should still accept.
        verify_sha256(bytes, &expected.to_uppercase(), "test").expect("case-insensitive");
    }
}
