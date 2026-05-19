//! `pkg-fetch` -- fetch a source tarball + verify it.
//!
//! Sole job: given a URL and a verification spec, fetch the bytes,
//! verify, and report the resulting sha256 + size + verification
//! outcome. The bytes are written to the caller's chosen
//! destination path via tmp+rename so a half-fetched or
//! verification-failed download never lands on disk.
//!
//! Network: `ureq` over TLS for `http://` and `https://`. The
//! `file://` scheme is also accepted; it's used in tests and as the
//! escape hatch for already-downloaded tarballs.
//!
//! Verification modes (see [`Verification`]):
//!
//! - **`KnownSha256`**: operator (or upstream-watcher) pasted the
//!   expected sha256. Bytes are hashed during the stream; mismatch
//!   surfaces as [`Error::Sha256Mismatch`] *before* the destination
//!   rename, so on error the destination is untouched.
//!
//! - **`Auto`**: probe host-specific patterns for a sibling
//!   checksum. v0 covers `<url>.sha256` (single-line hex or
//!   `<hex>  <filename>` form) and a sibling `SHA256SUMS` file.
//!   Auto fails (rather than silently downgrading to `None`) when
//!   no checksum source is found, so a build of an unfamiliar
//!   upstream gets a loud "tell me how to verify this" surface
//!   rather than a quiet trust.
//!
//! - **`GpgSig`**: API-shaped, currently returns
//!   [`Error::NotImplemented`]. The wider GPG decision lands when
//!   the Rust GPG ecosystem story has been settled.
//!
//! - **`None`**: fetch, hash, return [`VerificationOutcome::NotVerified`].
//!   Callers (designer) are expected to refuse to *use* the result
//!   unless the URL host is on an allowed-hosts list AND the
//!   operator explicitly opted in.
//!
//! See `docs/components/pkg-fetch.md` for the rationale + the
//! trust-model picture.

#![forbid(unsafe_code)]

pub mod error;

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub use error::Error;
use sha2::{Digest, Sha256};

/// Read-side cap on downloaded bytes. 4GiB. Sources larger than
/// this should be rare in the urlinux corpus; the cap mostly exists
/// to bound tar-bomb / runaway-server risk.
pub const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Per-request HTTP read timeout. Matches dispatcher's defaults so
/// designer's overall budget is predictable.
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 60;

/// Caller-supplied fetch request.
#[derive(Debug)]
pub struct FetchRequest<'a> {
    pub url: &'a str,
    pub verification: Verification<'a>,
    /// Absolute path to write the verified bytes to. The directory
    /// must already exist; the file is written via tmp+rename so a
    /// failed verification never lands at this path.
    pub destination: &'a Path,
    /// Maximum bytes to download before giving up. Defaults to
    /// [`DEFAULT_MAX_BYTES`].
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum Verification<'a> {
    /// Operator (or upstream-watcher) provided the expected sha256.
    KnownSha256 { sha256: &'a str },
    /// Probe in order: `<url>.sha256`, sibling `SHA256SUMS`, then
    /// (when `gpg_keyring` is `Some`) a detached `<url>.sig`
    /// verified against the keyring. First successful source
    /// wins; if all probes fail the caller gets a
    /// `VerificationFailed` explaining what was tried.
    Auto { gpg_keyring: Option<&'a Path> },
    /// Strict GPG signature verification. Refuses if the sig is
    /// absent or no key in the keyring matches; never falls
    /// through to sha256 siblings.
    GpgSig { sig_url: &'a str, keyring: &'a Path },
    /// Fetch + hash, no verification. Returns
    /// [`VerificationOutcome::NotVerified`]; designer refuses to
    /// dispatch results in this mode unless the host is on the
    /// allowed-hosts list AND the operator opted in.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResult {
    pub bytes_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub verification: VerificationOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// The bytes matched a trusted source's claim of their sha256.
    /// `method` is one of: `"operator"`, `"sibling_sha256"`,
    /// `"sha256sums"`. `source` is human-readable provenance.
    Verified { method: &'static str, source: String },
    /// `Verification::None`. Bytes are on disk but no trusted
    /// source vouched for them.
    NotVerified,
}

/// Fetch + verify entry point. On success, the bytes are at
/// `destination` with sha256 matching `result.sha256`. On error
/// (any verification failure, transport error, or io error), the
/// destination is untouched.
pub fn fetch(req: &FetchRequest<'_>) -> Result<FetchResult, Error> {
    let max_bytes = req.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);

    // Stream bytes through sha256 into a tmp file. We don't commit
    // to the destination until verification passes.
    let tmp_path = tmp_sibling(req.destination);
    let (sha256, size) = stream_to(&tmp_path, req.url, max_bytes)?;

    let outcome_result: Result<VerificationOutcome, Error> = match &req.verification {
        Verification::KnownSha256 { sha256: expected } => {
            verify_known(expected, &sha256, "operator")
        }
        Verification::Auto { gpg_keyring } => {
            verify_auto(req.url, &sha256, max_bytes, &tmp_path, *gpg_keyring)
        }
        Verification::GpgSig { sig_url, keyring } => {
            verify_gpg_sig(sig_url, keyring, &tmp_path, max_bytes)
        }
        Verification::None => Ok(VerificationOutcome::NotVerified),
    };
    let outcome = match outcome_result {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    std::fs::rename(&tmp_path, req.destination)?;
    Ok(FetchResult {
        bytes_path: req.destination.to_path_buf(),
        sha256,
        size,
        verification: outcome,
    })
}

/// Stream `url` into `dest_tmp`, hashing as we go. Honors `max_bytes`.
fn stream_to(dest_tmp: &Path, url: &str, max_bytes: u64) -> Result<(String, u64), Error> {
    if let Some(parent) = dest_tmp.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(dest_tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest_tmp)?;

    let mut reader: Box<dyn Read> = open_url_for_read(url)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    let result = (|| -> Result<(String, u64), Error> {
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| Error::Http("body size overflow".into()))?;
            if total > max_bytes {
                return Err(Error::Http(format!(
                    "response exceeded max_bytes={max_bytes}"
                )));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])?;
        }
        let sha256 = hex::encode(hasher.finalize());
        Ok((sha256, total))
    })();
    match result {
        Ok(v) => {
            file.sync_all()?;
            drop(file);
            Ok(v)
        }
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(dest_tmp);
            Err(e)
        }
    }
}

/// Build a reader for `url`. Supports `http`, `https`, `file`.
fn open_url_for_read(url: &str) -> Result<Box<dyn Read>, Error> {
    match scheme_of(url)? {
        "http" | "https" => {
            let agent = ureq::AgentBuilder::new()
                .timeout_read(std::time::Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS))
                .build();
            let resp = agent
                .get(url)
                .call()
                .map_err(|e| Error::Http(e.to_string()))?;
            Ok(Box::new(resp.into_reader()))
        }
        "file" => {
            let path = file_url_to_path(url)?;
            let f = File::open(&path)?;
            Ok(Box::new(f))
        }
        other => Err(Error::UnsupportedScheme(other.to_string())),
    }
}

/// `scheme://...` -> `"scheme"`.
fn scheme_of(url: &str) -> Result<&str, Error> {
    let (s, _) = url
        .split_once("://")
        .ok_or_else(|| Error::InvalidUrl(url.to_string(), "missing scheme"))?;
    if s.is_empty() {
        return Err(Error::InvalidUrl(url.to_string(), "empty scheme"));
    }
    Ok(s)
}

/// `file:///abs/path` -> `/abs/path`. Rejects relative file:// URLs.
fn file_url_to_path(url: &str) -> Result<PathBuf, Error> {
    let path = url
        .strip_prefix("file://")
        .ok_or_else(|| Error::InvalidUrl(url.to_string(), "expected file://"))?;
    if !path.starts_with('/') {
        return Err(Error::InvalidUrl(
            url.to_string(),
            "file:// URL must be absolute (file:///...)",
        ));
    }
    Ok(PathBuf::from(path))
}

fn verify_known(
    expected: &str,
    actual: &str,
    method: &'static str,
) -> Result<VerificationOutcome, Error> {
    let expected_norm = expected.trim().to_ascii_lowercase();
    if expected_norm.len() != 64 || !expected_norm.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::BadSha256Hex(expected.to_string()));
    }
    if expected_norm == *actual {
        Ok(VerificationOutcome::Verified {
            method,
            source: format!("paste:{method}"),
        })
    } else {
        Err(Error::Sha256Mismatch {
            expected: expected_norm,
            actual: actual.to_string(),
        })
    }
}

fn verify_auto(
    url: &str,
    actual: &str,
    max_bytes: u64,
    data_path: &Path,
    gpg_keyring: Option<&Path>,
) -> Result<VerificationOutcome, Error> {
    // Probe 1: `<url>.sha256` -- some upstreams ship a single-line
    // hex of just our file.
    let sha256_url = format!("{url}.sha256");
    if let Some(hex) = try_fetch_text(&sha256_url, max_bytes)? {
        // Accept either `<hex>` or `<hex>  <filename>` (GNU coreutils
        // sha256sum output).
        let candidate = hex.split_ascii_whitespace().next().unwrap_or("").trim();
        if !candidate.is_empty() {
            return verify_known(candidate, actual, "sibling_sha256");
        }
    }

    // Probe 2: sibling SHA256SUMS (or sha256sums) listing.
    let split = split_url_filename(url);
    if let Some((parent_url, filename)) = split.as_ref() {
        for sums_name in &["SHA256SUMS", "sha256sums"] {
            let sums_url = format!("{parent_url}/{sums_name}");
            if let Some(body) = try_fetch_text(&sums_url, max_bytes)? {
                if let Some(hex) = lookup_in_sha256sums(&body, filename) {
                    return verify_known(&hex, actual, "sha256sums");
                }
            }
        }
    }

    // Probe 3 (when caller supplied a keyring): detached
    // `<url>.sig` against that keyring. The keyring is opt-in;
    // callers without an upstream-trust config don't get this
    // probe and pkg-fetch's Auto chain stays sha256-only.
    if let Some(keyring) = gpg_keyring {
        let sig_url = format!("{url}.sig");
        // verify_gpg_sig already handles 404 of sig_url as
        // GpgSignatureInvalid; we want to fall through to the
        // final VerificationFailed in that case instead of
        // surfacing the GPG error to the operator (the .sig
        // simply wasn't there, which is normal for non-signed
        // upstreams). Swallow GpgSignatureInvalid; keep real
        // errors.
        match verify_gpg_sig(&sig_url, keyring, data_path, max_bytes) {
            Ok(outcome) => return Ok(outcome),
            Err(Error::GpgSignatureInvalid { .. }) => {}  // probe miss
            Err(e) => return Err(e),
        }
    }

    if split.is_none() {
        return Err(Error::VerificationFailed {
            reason: "Auto mode could not derive sibling URL from input".into(),
        });
    }
    let gpg_hint = match gpg_keyring {
        Some(_) => " or .sig",
        None => "",
    };
    Err(Error::VerificationFailed {
        reason: format!(
            "no sibling .sha256, SHA256SUMS{gpg_hint} for {url}; \
             pass --sha256 <hex> explicitly or configure [upstream_trust] \
             with a keyring containing the upstream maintainer's key"
        ),
    })
}

/// Verify a detached GPG signature on the bytes at `data_path`
/// using any public key found in `keyring`. `keyring` may be a
/// single ASCII-armored or binary public-key file, or a directory
/// of such files (we try every regular file in it; non-key files
/// are silently skipped).
///
/// On success, returns `Verified { method: "gpg_sig", source:
/// "<fingerprint>" }`. On no-keys-matched, returns
/// `GpgKeyMissing` -- the operator either trusts the wrong key
/// or hasn't installed the right one yet.
fn verify_gpg_sig(
    sig_url: &str,
    keyring: &Path,
    data_path: &Path,
    max_bytes: u64,
) -> Result<VerificationOutcome, Error> {
    use pgp::composed::{Deserializable, StandaloneSignature};
    use pgp::types::PublicKeyTrait;

    let sig_bytes = match try_fetch_bytes(sig_url, max_bytes)? {
        Some(b) => b,
        None => {
            return Err(Error::GpgSignatureInvalid {
                reason: format!("signature URL not found: {sig_url}"),
            });
        }
    };

    // Try ASCII-armored first; on parse failure fall back to raw
    // binary. GNU mirrors ship armored .sig files (-----BEGIN PGP
    // SIGNATURE-----); some projects ship binary .sig.
    let sig = match StandaloneSignature::from_armor_single(std::io::Cursor::new(&sig_bytes)) {
        Ok((s, _)) => s,
        Err(_) => StandaloneSignature::from_bytes(std::io::Cursor::new(&sig_bytes))
            .map_err(|e| Error::GpgSignatureInvalid {
                reason: format!("could not parse signature ({e})"),
            })?,
    };

    let keys = load_keyring(keyring)?;
    if keys.is_empty() {
        return Err(Error::GpgKeyringEmpty {
            path: keyring.display().to_string(),
        });
    }

    let data = std::fs::read(data_path)?;

    // Try the primary key + every subkey of every transferable
    // public-key block. First match wins.
    for key in &keys {
        if sig.verify(&key.primary_key, &data).is_ok() {
            return Ok(VerificationOutcome::Verified {
                method: "gpg_sig",
                source: format!("gpg:{}", hex::encode(key.primary_key.fingerprint().as_bytes())),
            });
        }
        for subkey in &key.public_subkeys {
            if sig.verify(&subkey.key, &data).is_ok() {
                return Ok(VerificationOutcome::Verified {
                    method: "gpg_sig",
                    source: format!(
                        "gpg:{} (subkey of {})",
                        hex::encode(subkey.key.fingerprint().as_bytes()),
                        hex::encode(key.primary_key.fingerprint().as_bytes()),
                    ),
                });
            }
        }
    }
    Err(Error::GpgKeyMissing)
}

/// Load every transferable public-key block findable under
/// `path`. `path` may be a file or a directory; in directory mode
/// we attempt every regular file and silently skip ones that
/// don't parse (so the operator can drop README.md / .gitkeep /
/// etc. into the keyring dir without breaking everything).
fn load_keyring(path: &Path) -> Result<Vec<pgp::composed::SignedPublicKey>, Error> {
    use pgp::composed::{Deserializable, SignedPublicKey};

    let mut out: Vec<SignedPublicKey> = Vec::new();
    let meta = std::fs::metadata(path)?;
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                let bytes = std::fs::read(&p)?;
                // Each file may carry one OR many keys; try the
                // many-armored path first, then single-binary.
                if let Ok(iter) = SignedPublicKey::from_armor_many(std::io::Cursor::new(&bytes)) {
                    for k in iter.0.flatten() {
                        out.push(k);
                    }
                } else if let Ok(k) = SignedPublicKey::from_bytes(std::io::Cursor::new(&bytes)) {
                    out.push(k);
                }
            }
        }
    } else if meta.is_file() {
        let bytes = std::fs::read(path)?;
        if let Ok(iter) = SignedPublicKey::from_armor_many(std::io::Cursor::new(&bytes)) {
            for k in iter.0.flatten() {
                out.push(k);
            }
        } else if let Ok(k) = SignedPublicKey::from_bytes(std::io::Cursor::new(&bytes)) {
            out.push(k);
        }
    }
    Ok(out)
}

/// Fetch a URL into a Vec<u8>. Returns Ok(None) when the URL
/// 404s; Ok(Some(bytes)) on success; Err on transport / oversize.
/// Sibling helper to [`try_fetch_text`], used for binary
/// signatures.
fn try_fetch_bytes(url: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, Error> {
    match scheme_of(url)? {
        "http" | "https" => {
            let agent = ureq::AgentBuilder::new()
                .timeout_read(std::time::Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS))
                .build();
            match agent.get(url).call() {
                Ok(resp) => {
                    let mut reader = resp.into_reader().take(max_bytes);
                    let mut buf = Vec::new();
                    reader.read_to_end(&mut buf)?;
                    Ok(Some(buf))
                }
                Err(ureq::Error::Status(404, _)) => Ok(None),
                Err(e) => Err(Error::Http(e.to_string())),
            }
        }
        "file" => {
            let path = file_url_to_path(url)?;
            match std::fs::read(&path) {
                Ok(b) => Ok(Some(b)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
        other => Err(Error::UnsupportedScheme(other.to_string())),
    }
}

/// Fetch a small text file (eg. SHA256SUMS). Returns Ok(None) when
/// the URL 404s; Ok(Some(body)) on success; Err on transport error
/// or oversized response.
fn try_fetch_text(url: &str, max_bytes: u64) -> Result<Option<String>, Error> {
    match scheme_of(url)? {
        "http" | "https" => {
            let agent = ureq::AgentBuilder::new()
                .timeout_read(std::time::Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS))
                .build();
            match agent.get(url).call() {
                Ok(resp) => {
                    let mut reader = resp.into_reader().take(max_bytes);
                    let mut buf = String::new();
                    reader.read_to_string(&mut buf)?;
                    Ok(Some(buf))
                }
                Err(ureq::Error::Status(404, _)) => Ok(None),
                Err(e) => Err(Error::Http(e.to_string())),
            }
        }
        "file" => {
            let path = file_url_to_path(url)?;
            match std::fs::read_to_string(&path) {
                Ok(s) => Ok(Some(s)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
        other => Err(Error::UnsupportedScheme(other.to_string())),
    }
}

/// Parse a coreutils-style `sha256sum` listing, return the hash for
/// `filename` if present.
///
/// Recognized line shape (per file): `<64-hex>  <filename>` with two
/// spaces between fields; the second space may be `*` for binary
/// mode. Lines starting with `#` and blank lines are skipped.
fn lookup_in_sha256sums(body: &str, filename: &str) -> Option<String> {
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex, rest) = line.split_once(char::is_whitespace)?;
        let name = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '*');
        if name == filename && hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

fn split_url_filename(url: &str) -> Option<(String, String)> {
    let q = url.split_once('?').map(|(a, _)| a).unwrap_or(url);
    let (parent, file) = q.rsplit_once('/')?;
    if file.is_empty() {
        return None;
    }
    Some((parent.to_string(), file.to_string()))
}

fn tmp_sibling(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    dest.with_file_name(name)
}

/// Whether `host` is in `allowed`. Caller pulls `allowed` from
/// `data/designer/upstream/policy.toml` (or wherever the trust
/// policy lives) and decides whether a `NotVerified` outcome is
/// acceptable. pkg-fetch never enforces this itself -- the caller
/// owns the policy decision.
pub fn host_allowed(url: &str, allowed: &[String]) -> Result<bool, Error> {
    let host = url_host(url)?;
    Ok(allowed.iter().any(|h| h == &host))
}

fn url_host(url: &str) -> Result<String, Error> {
    let after_scheme = url
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| Error::InvalidUrl(url.to_string(), "missing scheme"))?;
    let host_port = after_scheme
        .split('/')
        .next()
        .unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty() {
        return Err(Error::InvalidUrl(url.to_string(), "empty host"));
    }
    Ok(host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_payload(dir: &Path, name: &str, body: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn sha256_hex(b: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(b);
        hex::encode(h.finalize())
    }

    fn file_url(p: &Path) -> String {
        format!("file://{}", p.display())
    }

    #[test]
    fn file_url_known_sha256_round_trip() {
        let tmp = tempdir().unwrap();
        let body = b"hello world\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::KnownSha256 {
                sha256: &sha256_hex(body),
            },
            destination: &dest,
            max_bytes: None,
        };
        let result = fetch(&req).unwrap();
        assert_eq!(result.sha256, sha256_hex(body));
        assert_eq!(result.size, body.len() as u64);
        match &result.verification {
            VerificationOutcome::Verified { method, .. } => assert_eq!(*method, "operator"),
            other => panic!("expected Verified, got {other:?}"),
        }
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn sha256_mismatch_leaves_destination_untouched() {
        let tmp = tempdir().unwrap();
        let body = b"hello";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let wrong = "0".repeat(64);
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::KnownSha256 { sha256: &wrong },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::Sha256Mismatch { .. }), "got {err:?}");
        assert!(!dest.exists(), "destination must NOT exist after failed verify");
        assert!(!dest.with_file_name("dest.bin.tmp").exists(), "tmp must be cleaned");
    }

    #[test]
    fn malformed_known_sha256_rejected_up_front() {
        let tmp = tempdir().unwrap();
        let body = b"x";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::KnownSha256 { sha256: "not hex" },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::BadSha256Hex(_)), "got {err:?}");
    }

    #[test]
    fn verification_none_returns_not_verified() {
        let tmp = tempdir().unwrap();
        let body = b"hi";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        assert_eq!(r.verification, VerificationOutcome::NotVerified);
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn auto_finds_sibling_sha256_file() {
        let tmp = tempdir().unwrap();
        let body = b"automatic\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        write_payload(tmp.path(), "src.bin.sha256", sha256_hex(body).as_bytes());
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto { gpg_keyring: None },
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, .. } => {
                assert_eq!(*method, "sibling_sha256")
            }
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn auto_finds_sha256sums_listing() {
        let tmp = tempdir().unwrap();
        let body = b"second\n";
        let src = write_payload(tmp.path(), "second.tar.gz", body);
        let other = b"other content\n";
        let listing = format!(
            "{}  first.tar.gz\n{}  second.tar.gz\n",
            sha256_hex(other),
            sha256_hex(body),
        );
        write_payload(tmp.path(), "SHA256SUMS", listing.as_bytes());
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto { gpg_keyring: None },
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, .. } => assert_eq!(*method, "sha256sums"),
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn auto_fails_loudly_when_no_checksum_source() {
        let tmp = tempdir().unwrap();
        let body = b"untrusted\n";
        let src = write_payload(tmp.path(), "lonely.bin", body);
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto { gpg_keyring: None },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        match err {
            Error::VerificationFailed { reason } => {
                assert!(reason.contains("no sibling .sha256"), "{reason}");
            }
            other => panic!("expected VerificationFailed, got {other:?}"),
        }
        assert!(!dest.exists());
    }

    // ---- GpgSig fixtures ----

    /// Generate a fresh OpenPGP signing keypair at test time.
    /// Self-contained: no checked-in fixtures, no system gpg
    /// dependency. Returns (signed_secret_for_signing,
    /// armored_public_key_blob_for_keyring).
    fn make_test_key() -> (pgp::composed::SignedSecretKey, String) {
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::crypto::sym::SymmetricKeyAlgorithm;
        use pgp::types::{CompressionAlgorithm, SecretKeyTrait};
        use smallvec::smallvec;

        let mut rng = rand::thread_rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::EdDSALegacy)
            .can_sign(true)
            .primary_user_id("pkg-fetch test key <test@example.invalid>".into())
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
            .build()
            .unwrap();
        let secret = params.generate(&mut rng).unwrap();
        let signed_secret = secret.sign(&mut rng, String::new).unwrap();
        let signed_public = signed_secret.public_key();
        let signed_public = signed_public
            .sign(&mut rng, &signed_secret, String::new)
            .unwrap();
        let armored = signed_public
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        (signed_secret, armored)
    }

    /// Sign `data` with `signing_key`, return the armored
    /// detached signature.
    fn sign_detached(
        signing_key: &pgp::composed::SignedSecretKey,
        data: &[u8],
    ) -> String {
        use pgp::composed::{ArmorOptions, StandaloneSignature};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;

        let mut cfg = SignatureConfig::v4(
            SignatureType::Binary,
            signing_key.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        cfg.hashed_subpackets =
            vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
                std::time::SystemTime::now().into(),
            ))];
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::Issuer(signing_key.key_id()))];
        let sig = cfg
            .sign(signing_key, String::new, std::io::Cursor::new(data))
            .unwrap();
        let standalone = StandaloneSignature::new(sig);
        standalone
            .to_armored_string(ArmorOptions::default())
            .unwrap()
    }

    #[test]
    fn gpg_sig_happy_path_verifies() {
        let tmp = tempdir().unwrap();
        let body = b"the bytes a real upstream would ship\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let (signing_key, armored_pubkey) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey).unwrap();
        let sig_text = sign_detached(&signing_key, body);
        let sig_path = tmp.path().join("src.bin.sig");
        std::fs::write(&sig_path, sig_text).unwrap();
        let sig_url = file_url(&sig_path);

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &sig_url,
                keyring: &keyring,
            },
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, source } => {
                assert_eq!(*method, "gpg_sig");
                assert!(source.starts_with("gpg:"), "got {source}");
            }
            other => panic!("expected Verified, got {other:?}"),
        }
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn gpg_sig_tampered_data_is_rejected() {
        // The tarball we feed is different from the bytes we
        // signed; the signature MUST fail to verify.
        let tmp = tempdir().unwrap();
        let original = b"the signed bytes\n";
        let tampered = b"the OTHER bytes\n";
        let src = write_payload(tmp.path(), "src.bin", tampered);
        let dest = tmp.path().join("dest.bin");

        let (signing_key, armored_pubkey) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey).unwrap();
        // Sign the original bytes, not the tampered ones.
        let sig_text = sign_detached(&signing_key, original);
        let sig_path = tmp.path().join("src.bin.sig");
        std::fs::write(&sig_path, sig_text).unwrap();

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&sig_path),
                keyring: &keyring,
            },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
        assert!(!dest.exists(), "destination must not exist after verify fail");
    }

    #[test]
    fn gpg_sig_wrong_key_in_keyring_is_rejected() {
        // Operator trusts key A; signature was made with key B.
        let tmp = tempdir().unwrap();
        let body = b"signed-by-B\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let (_unrelated_key, armored_pubkey_a) = make_test_key();
        let (signing_key_b, _armored_pubkey_b) = make_test_key();
        // Keyring carries only key A.
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey_a).unwrap();
        // Signature is by key B.
        let sig_text = sign_detached(&signing_key_b, body);
        let sig_path = tmp.path().join("src.bin.sig");
        std::fs::write(&sig_path, sig_text).unwrap();

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&sig_path),
                keyring: &keyring,
            },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
    }

    #[test]
    fn gpg_sig_missing_signature_url_is_rejected() {
        let tmp = tempdir().unwrap();
        let body = b"x";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let (_, armored_pubkey) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey).unwrap();
        // sig_url points at a non-existent file
        let absent = tmp.path().join("not-there.sig");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&absent),
                keyring: &keyring,
            },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::GpgSignatureInvalid { .. }), "got {err:?}");
    }

    #[test]
    fn gpg_sig_empty_keyring_is_rejected() {
        let tmp = tempdir().unwrap();
        let body = b"x";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let (signing_key, _) = make_test_key();
        // Keyring exists but is empty.
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, b"").unwrap();
        let sig_path = tmp.path().join("src.bin.sig");
        std::fs::write(&sig_path, sign_detached(&signing_key, body)).unwrap();

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&sig_path),
                keyring: &keyring,
            },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::GpgKeyringEmpty { .. }), "got {err:?}");
    }

    #[test]
    fn auto_falls_through_to_gpg_when_keyring_supplied() {
        // The whole point of the parameterised Auto: when sha256
        // siblings are absent (GNU's case), but the operator has
        // configured a keyring and the upstream ships a .sig,
        // verification still succeeds. The agent calling
        // seed_attach_upstream doesn't have to know in advance
        // which projects use sha256 vs GPG.
        let tmp = tempdir().unwrap();
        let body = b"only signed, no sha256 sibling\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let (signing_key, armored_pubkey) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey).unwrap();
        // Plant the .sig at <url>.sig -- the default Auto probe path.
        let sig_path = tmp.path().join("src.bin.sig");
        std::fs::write(&sig_path, sign_detached(&signing_key, body)).unwrap();

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto {
                gpg_keyring: Some(&keyring),
            },
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, .. } => assert_eq!(*method, "gpg_sig"),
            other => panic!("expected Verified via gpg_sig, got {other:?}"),
        }
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn auto_prefers_sha256_when_both_paths_exist() {
        // If both sibling sha256 AND .sig are present, sha256
        // wins (cheaper probe; established in pkg-fetch's existing
        // chain order). The keyring path is the fallback, not
        // the preferred source.
        let tmp = tempdir().unwrap();
        let body = b"both verification paths\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        write_payload(tmp.path(), "src.bin.sha256", sha256_hex(body).as_bytes());

        let (signing_key, armored_pubkey) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey).unwrap();
        std::fs::write(
            tmp.path().join("src.bin.sig"),
            sign_detached(&signing_key, body),
        )
        .unwrap();

        let dest = tmp.path().join("dest.bin");
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto {
                gpg_keyring: Some(&keyring),
            },
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, .. } => {
                assert_eq!(*method, "sibling_sha256", "sha256 should win");
            }
            other => panic!("expected sibling_sha256, got {other:?}"),
        }
    }

    #[test]
    fn auto_without_keyring_does_not_probe_sig() {
        // The keyring is opt-in. When None, Auto stays sha256-
        // only -- a .sig sitting next to the file doesn't get
        // probed.
        let tmp = tempdir().unwrap();
        let body = b"unsigned-looking\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        // Plant a sig that would verify if we DID probe it.
        let (signing_key, armored_pubkey) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pubkey).unwrap();
        std::fs::write(
            tmp.path().join("src.bin.sig"),
            sign_detached(&signing_key, body),
        )
        .unwrap();

        let dest = tmp.path().join("dest.bin");
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto { gpg_keyring: None },
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::VerificationFailed { .. }), "got {err:?}");
    }

    #[test]
    fn gpg_sig_keyring_as_directory_loads_all_keys() {
        let tmp = tempdir().unwrap();
        let body = b"directory-keyring\n";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let (signing_key, armored_pub) = make_test_key();
        let (_other_key, armored_other) = make_test_key();
        let keyring_dir = tmp.path().join("keys");
        std::fs::create_dir_all(&keyring_dir).unwrap();
        std::fs::write(keyring_dir.join("real.asc"), armored_pub).unwrap();
        std::fs::write(keyring_dir.join("other.asc"), armored_other).unwrap();
        // A non-key file in the same dir should not break the load.
        std::fs::write(keyring_dir.join("README"), b"ignore me\n").unwrap();

        let sig_path = tmp.path().join("src.bin.sig");
        std::fs::write(&sig_path, sign_detached(&signing_key, body)).unwrap();

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&sig_path),
                keyring: &keyring_dir,
            },
            destination: &dest,
            max_bytes: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, .. } => assert_eq!(*method, "gpg_sig"),
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn unsupported_scheme_rejected() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("d.bin");
        let req = FetchRequest {
            url: "ftp://example.com/foo.tar.gz",
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::UnsupportedScheme(_)), "got {err:?}");
    }

    #[test]
    fn relative_file_url_rejected() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("d.bin");
        let req = FetchRequest {
            url: "file://relative/path",
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::InvalidUrl(_, _)), "got {err:?}");
    }

    #[test]
    fn max_bytes_cap_enforced() {
        let tmp = tempdir().unwrap();
        let body = b"this body is a few dozen bytes long, well over our cap";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");

        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::None,
            destination: &dest,
            max_bytes: Some(8),
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::Http(_)), "got {err:?}");
        assert!(!dest.exists());
    }

    // ---- helper-fn unit coverage ----

    #[test]
    fn split_url_filename_basic() {
        let (parent, name) =
            split_url_filename("https://example.com/dir/foo-1.0.tar.gz").unwrap();
        assert_eq!(parent, "https://example.com/dir");
        assert_eq!(name, "foo-1.0.tar.gz");
    }

    #[test]
    fn split_url_filename_drops_query() {
        let (parent, name) =
            split_url_filename("https://example.com/a/b?token=x").unwrap();
        assert_eq!(parent, "https://example.com/a");
        assert_eq!(name, "b");
    }

    #[test]
    fn lookup_in_sha256sums_finds_named_file() {
        let body = "aaaa...  first\n0000000000000000000000000000000000000000000000000000000000000001  second.bin\n";
        let hash = lookup_in_sha256sums(body, "second.bin").unwrap();
        assert_eq!(hash, "0000000000000000000000000000000000000000000000000000000000000001");
    }

    #[test]
    fn lookup_in_sha256sums_skips_comments_and_blanks() {
        let body =
            "# header\n\n0000000000000000000000000000000000000000000000000000000000000002  x.bin\n";
        let hash = lookup_in_sha256sums(body, "x.bin").unwrap();
        assert!(hash.ends_with("2"));
    }

    #[test]
    fn lookup_in_sha256sums_ignores_non_hex_field() {
        let body = "notahash  foo\n0000000000000000000000000000000000000000000000000000000000000003  foo\n";
        let hash = lookup_in_sha256sums(body, "foo").unwrap();
        assert!(hash.ends_with("3"));
    }

    #[test]
    fn url_host_extracts_host_without_port() {
        assert_eq!(url_host("https://example.com/x").unwrap(), "example.com");
        assert_eq!(url_host("https://a.b.c:8080/x").unwrap(), "a.b.c");
    }

    #[test]
    fn host_allowed_membership() {
        let allowed = vec!["ftp.gnu.org".to_string(), "github.com".to_string()];
        assert!(host_allowed("https://ftp.gnu.org/gnu/foo", &allowed).unwrap());
        assert!(!host_allowed("https://example.com/x", &allowed).unwrap());
    }
}
