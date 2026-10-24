//! `pkg-fetch` -- fetch a source tarball + verify it.
//!
//! Sole job: given a URL and a verification spec, fetch the bytes,
//! verify, and report the resulting sha256 + size + verification
//! outcome. The bytes are written to the caller's chosen
//! destination path via `repo_layout::atomic_write_streamed`
//! (tmp + fsync + rename) so a half-fetched or verification-failed
//! download never lands on disk.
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
//! - **`Auto`**: a sibling `<name>.sha256` (a bare digest, or a GNU or
//!   BSD `--tag` line for this file), then a sibling `SHA256SUMS`.
//!   Fails, rather than downgrading to `None`, when neither lists it.
//!
//! - **`GpgSig`**: a detached Binary signature (any of up to 8 in the
//!   file), checked against a caller-supplied keyring; MD5 and RIPEMD-160
//!   signatures, expired or mis-dated signatures, and revoked, expired,
//!   unbound or non-signing keys are refused.
//!
//! - **`None`**: fetch and hash only; [`VerificationOutcome::NotVerified`].
//!
//! See `docs/components/pkg-fetch.md` for the rationale + the
//! trust-model picture.

#![forbid(unsafe_code)]

pub mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub use error::Error;
use sha2::{Digest, Sha256};

/// Payload cap when the request sets none: a runaway-server guard.
pub const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Per read, not per transfer: a slow large download is fine.
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 60;

/// Safe to retry: verification runs before the rename, so a truncated or
/// substituted body is never committed.
pub const DEFAULT_FETCH_ATTEMPTS: u32 = 4;

/// Caller-supplied fetch request.
#[derive(Debug)]
pub struct FetchRequest<'a> {
    pub url: &'a str,
    pub verification: Verification<'a>,
    /// Written by tmp + rename, so a failed fetch leaves it untouched.
    pub destination: &'a Path,
    pub max_bytes: Option<u64>,
    /// `None`: no policy; redirects go wherever the server points.
    /// `Some(list)`: every request URL and final URL, sidecars and the
    /// signature included, must be on `list`; no https->http redirect,
    /// no file://.
    pub allowed_hosts: Option<&'a [String]>,
}

#[derive(Debug, Clone)]
pub enum Verification<'a> {
    /// Operator (or upstream-watcher) provided the expected sha256.
    KnownSha256 { sha256: &'a str },
    /// Never tries GPG: that trust is per recipe, so always explicit.
    Auto,
    /// `keyring` is a key file (armored or binary) or a directory of them.
    GpgSig {
        sig_url: &'a str,
        keyring: &'a Path,
        validity: KeyValidity,
    },
    None,
}

/// The time GpgSig judges key, subkey and signature expiry at. A
/// revocation refuses at any time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyValidity {
    /// The current clock: pinning a release.
    #[default]
    Now,
    /// The signature's creation time (the current clock if it has none).
    /// For re-verifying bytes already pinned by sha256 against a key
    /// snapshot that has expired since; the signer chooses that time.
    AtSignature,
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
    /// `method`: "operator", "sibling_sha256", "sha256sums" or "gpg_sig";
    /// `source` is `gpg:<primary fingerprint>` for gpg_sig. `sig_created`
    /// (gpg_sig only) is when a re-verifier checks key validity.
    Verified {
        method: &'static str,
        source: String,
        sig_created: Option<String>,
    },
    NotVerified,
}

pub fn fetch(req: &FetchRequest<'_>) -> Result<FetchResult, Error> {
    fetch_with_sleep(req, std::thread::sleep)
}

fn fetch_with_sleep(
    req: &FetchRequest<'_>,
    sleep: impl Fn(std::time::Duration),
) -> Result<FetchResult, Error> {
    // Sidecars and the signature retry where they are fetched; a failure
    // after the payload streamed must not download it again.
    let retry_payload = |f: &Failed| matches!(f, Failed::Payload(e) if is_retryable(e));
    with_retries(&sleep, retry_payload, || fetch_once(req, &sleep)).map_err(|f| match f {
        Failed::Payload(e) | Failed::Later(e) => e,
    })
}

enum Failed {
    Payload(Error),
    Later(Error),
}

type Sleep<'a> = &'a dyn Fn(std::time::Duration);

fn with_retries<T, E>(
    sleep: Sleep<'_>,
    retryable: impl Fn(&E) -> bool,
    mut attempt: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    // A bounded `for`, so no mutated guard can make the retry infinite.
    let mut last: Option<E> = None;
    for n in 1..=DEFAULT_FETCH_ATTEMPTS {
        match attempt() {
            Ok(v) => return Ok(v),
            Err(e) => {
                if !retryable(&e) {
                    return Err(e);
                }
                if n < DEFAULT_FETCH_ATTEMPTS {
                    sleep(retry_delay(n));
                }
                last = Some(e);
            }
        }
    }
    Err(last.expect("the attempt budget is at least one"))
}

/// Everything else answers the same way on every attempt, and retrying a
/// wrong body would mask a substitution.
fn is_retryable(err: &Error) -> bool {
    match err {
        Error::Http(_) => true,
        Error::HttpStatus { status, .. } => matches!(status, 408 | 429 | 500..=599),
        _ => false,
    }
}

/// 2s, 4s, 8s: room for a transient server fault to clear, no more.
fn retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(1u64 << attempt.clamp(1, 6))
}

fn fetch_once(req: &FetchRequest<'_>, sleep: Sleep<'_>) -> Result<FetchResult, Failed> {
    let max_bytes = req.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);

    let keys = match &req.verification {
        Verification::GpgSig { keyring, .. } => load_signing_keys(keyring).map_err(Failed::Later)?,
        _ => Vec::new(),
    };
    let mut streamed = false;
    // Verify inside the closure: its Err removes the tmp before the rename.
    let mut staged: Option<(String, u64, VerificationOutcome)> = None;
    let write_result = repo_layout::atomic_write_streamed(req.destination, |file| {
        // GpgSig needs the body again, and the tmp is opened write-only.
        let mut tee: Option<Vec<u8>> =
            matches!(req.verification, Verification::GpgSig { .. }).then(Vec::new);
        let inner = (|| -> Result<(String, u64, VerificationOutcome), Error> {
            let (sha256, size) =
                stream_into(file, req.url, max_bytes, tee.as_mut(), req.allowed_hosts)?;
            streamed = true;
            let outcome = match &req.verification {
                Verification::KnownSha256 { sha256: expected } => {
                    verify_known(expected, &sha256, "operator")?
                }
                Verification::Auto => {
                    verify_auto(req.url, &sha256, req.allowed_hosts, sleep)?
                }
                Verification::GpgSig {
                    sig_url, validity, ..
                } => verify_gpg_sig(
                    sig_url,
                    &keys,
                    tee.as_deref().unwrap_or(&[]),
                    req.allowed_hosts,
                    *validity,
                    sleep,
                )?,
                Verification::None => VerificationOutcome::NotVerified,
            };
            Ok((sha256, size, outcome))
        })();
        match inner {
            Ok(v) => {
                staged = Some(v);
                Ok(())
            }
            Err(e) => Err(std::io::Error::other(e)),
        }
    });
    if let Err(e) = write_result {
        let e = match e.downcast::<Error>() {
            Ok(inner) => inner,
            Err(e) => Error::Io(e),
        };
        return Err(if streamed { Failed::Later(e) } else { Failed::Payload(e) });
    }
    let (sha256, size, verification) = staged.expect("closure ran to completion");
    Ok(FetchResult {
        bytes_path: req.destination.to_path_buf(),
        sha256,
        size,
        verification,
    })
}

fn stream_into(
    file: &mut File,
    url: &str,
    max_bytes: u64,
    mut tee: Option<&mut Vec<u8>>,
    allowed_hosts: Option<&[String]>,
) -> Result<(String, u64), Error> {
    let (mut reader, read_error) = open_url_for_read(url, allowed_hosts)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf).map_err(&read_error)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .filter(|t| *t <= max_bytes)
            .ok_or(Error::TooLarge { max_bytes })?;
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])?;
        if let Some(t) = tee.as_mut() {
            t.extend_from_slice(&buf[..n]);
        }
    }
    let sha256 = hex::encode(hasher.finalize());
    Ok((sha256, total))
}

/// Maps a read error to the retry taxonomy: a network read is a transport
/// fault (retried), a local one is not.
type ReadError = Box<dyn Fn(std::io::Error) -> Error>;

fn open_url_for_read(
    url: &str,
    allowed_hosts: Option<&[String]>,
) -> Result<(Box<dyn Read>, ReadError), Error> {
    match scheme_of(url)? {
        "http" | "https" => {
            check_host(url, allowed_hosts)?;
            let (req, route) = http_get(url)?;
            let resp = req.call().map_err(|e| http_error(url, e, &route))?;
            check_final_host(url, resp.get_url(), allowed_hosts)?;
            Ok((
                Box::new(resp.into_reader()),
                Box::new(|e| Error::Http(format!("reading body: {e}"))),
            ))
        }
        "file" => {
            refuse_file_under_policy(url, allowed_hosts)?;
            let path = file_url_to_path(url)?;
            let f = File::open(&path).map_err(path_io("source file", &path))?;
            Ok((
                Box::new(f),
                Box::new(move |source| Error::PathIo {
                    what: "source file",
                    path: path.clone(),
                    source,
                }),
            ))
        }
        other => Err(Error::UnsupportedScheme(other.to_string())),
    }
}

fn scheme_of(url: &str) -> Result<&str, Error> {
    let (s, _) = url
        .split_once("://")
        .ok_or_else(|| Error::InvalidUrl(url.to_string(), "missing scheme"))?;
    if s.is_empty() {
        return Err(Error::InvalidUrl(url.to_string(), "empty scheme"));
    }
    Ok(s)
}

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
    if !is_sha256_hex(&expected_norm) {
        return Err(Error::BadSha256Hex(expected.to_string()));
    }
    if expected_norm == *actual {
        Ok(VerificationOutcome::Verified {
            method,
            source: format!("paste:{method}"),
            sig_created: None,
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
    allowed_hosts: Option<&[String]>,
    sleep: Sleep<'_>,
) -> Result<VerificationOutcome, Error> {
    let (parent_url, filename) =
        split_url_filename(url).ok_or_else(|| Error::VerificationFailed {
            reason: format!("Auto mode could not derive a sibling URL from {url}"),
        })?;
    // A body that is not a checksum for this file (a soft-404 page, a
    // listing for other files) is absent, not an error: keep probing.
    let sha256_url = format!("{parent_url}/{filename}.sha256");
    if let Some(body) = try_fetch_text(&sha256_url, allowed_hosts, sleep)? {
        if let Some(hex) = sidecar_sha256(&body, filename) {
            return verify_known(&hex, actual, "sibling_sha256");
        }
    }

    for sums_name in &["SHA256SUMS", "sha256sums"] {
        let sums_url = format!("{parent_url}/{sums_name}");
        if let Some(body) = try_fetch_text(&sums_url, allowed_hosts, sleep)? {
            if let Some(hex) = lookup_in_sha256sums(&body, filename) {
                return verify_known(&hex, actual, "sha256sums");
            }
        }
    }
    Err(Error::VerificationFailed {
        reason: format!(
            "no sibling .sha256 or SHA256SUMS for {url}; \
             pass --sha256 <hex> explicitly, or use Verification::GpgSig \
             with the recipe's upstream-key.asc + .sig"
        ),
    })
}

/// gnupg and gnutls ship two; each one may hash the payload once per key
/// whose id it names.
const MAX_SIGNATURES: usize = 8;

/// Every signature packet in a `.sig`, armored or binary.
fn parse_detached_signatures(bytes: &[u8]) -> Result<Vec<pgp::packet::Signature>, Error> {
    use pgp::composed::{Deserializable, StandaloneSignature};
    let parsed: Vec<_> = match StandaloneSignature::from_armor_many(bytes) {
        Ok((sigs, _)) => sigs.take(MAX_SIGNATURES + 1).collect(),
        Err(_) => StandaloneSignature::from_bytes_many(bytes)
            .take(MAX_SIGNATURES + 1)
            .collect(),
    };
    let invalid = |reason: String| Error::GpgSignatureInvalid { reason };
    let sigs = parsed
        .into_iter()
        .map(|r| r.map(|s| s.signature))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(format!("could not parse signature ({e})")))?;
    if sigs.is_empty() {
        return Err(invalid("could not parse signature (no signature packet)".into()));
    }
    if sigs.len() > MAX_SIGNATURES {
        return Err(invalid(format!("more than {MAX_SIGNATURES} signatures")));
    }
    Ok(sigs)
}

fn check_signature_rules(sig: &pgp::packet::Signature) -> Result<(), Error> {
    // rpgp's verify honours the packet's own type: Text also matches
    // line-ending variants, and Standalone/Timestamp hash one data byte.
    let typ = sig.typ();
    if typ != pgp::packet::SignatureType::Binary {
        return Err(Error::GpgSignatureInvalid {
            reason: format!("unexpected signature type {typ:?}; a detached release signature is Binary"),
        });
    }
    // MD5 and RIPEMD-160 are collision-broken or obsolete. SHA-1 stays
    // until upstreams move off it: 12 of 83 live release .sigs use it.
    use pgp::crypto::hash::HashAlgorithm as H;
    let hash = sig.hash_alg();
    if !matches!(
        hash,
        H::SHA1 | H::SHA2_224 | H::SHA2_256 | H::SHA2_384 | H::SHA2_512 | H::SHA3_256 | H::SHA3_512
    ) {
        return Err(Error::GpgSignatureInvalid {
            reason: format!("weak hash algorithm {hash:?}; a release signature needs SHA-2 or better"),
        });
    }
    Ok(())
}

/// The first signature in the `.sig` that a usable key made wins.
/// `source` is `gpg:<primary fingerprint>`, even when a subkey signed.
fn verify_gpg_sig(
    sig_url: &str,
    keys: &[pgp::composed::SignedPublicKey],
    data: &[u8],
    allowed_hosts: Option<&[String]>,
    validity: KeyValidity,
    sleep: Sleep<'_>,
) -> Result<VerificationOutcome, Error> {
    let sig_bytes = match try_fetch_bytes(sig_url, allowed_hosts, sleep)? {
        Some(b) => b,
        None => {
            return Err(Error::GpgSignatureInvalid {
                reason: format!("signature URL not found: {sig_url}"),
            });
        }
    };

    // A refusal is remembered, so the operator sees "revoked" or
    // "expired" rather than "missing" when nothing else verifies.
    let mut rejected: Option<Error> = None;
    for sig in parse_detached_signatures(&sig_bytes)? {
        match verify_one(&sig, keys, data, validity) {
            Ok(Some(outcome)) => return Ok(outcome),
            Ok(None) => {}
            Err(e) => {
                rejected.get_or_insert(e);
            }
        }
    }
    Err(rejected.unwrap_or(Error::GpgKeyMissing))
}

/// `Ok(None)`: no key in the ring made `sig`.
fn verify_one(
    sig: &pgp::packet::Signature,
    keys: &[pgp::composed::SignedPublicKey],
    data: &[u8],
    validity: KeyValidity,
) -> Result<Option<VerificationOutcome>, Error> {
    use pgp::types::PublicKeyTrait;
    check_signature_rules(sig)?;
    let now = unix_now();
    let at = match validity {
        KeyValidity::Now => now,
        KeyValidity::AtSignature => sig.created().map_or(now, |c| c.timestamp()),
    };
    let mut rejected: Option<Error> = None;
    for key in keys {
        let fpr = hex::encode(key.primary_key.fingerprint().as_bytes());
        let usable = match signed_by(key, sig, data, at) {
            Ok(None) => continue,
            Ok(Some(signer_created)) => check_signature_time(sig, signer_created, now, at)
                .and_then(|()| check_key_validity(key, &fpr, at)),
            Err(e) => Err(e),
        };
        if let Err(e) = usable {
            rejected.get_or_insert(e);
            continue;
        }
        // `to_rfc3339` yields the `+00:00` offset form (valid RFC3339);
        // recorded as the attestation's `sig_created`.
        return Ok(Some(VerificationOutcome::Verified {
            method: "gpg_sig",
            source: format!("gpg:{fpr}"),
            sig_created: sig.created().map(|dt| dt.to_rfc3339()),
        }));
    }
    rejected.map_or(Ok(None), Err)
}

/// Clock skew a signature's creation time may run ahead of ours.
const SIG_FUTURE_SKEW_SECS: i64 = 24 * 60 * 60;

/// The signer set these fields to limit its own signature; gpg honours
/// them, so do we. `sig_created` is recorded as fact, so it must be sane.
/// Expiry is judged at `at`, the future bound always at `now`.
fn check_signature_time(
    sig: &pgp::packet::Signature,
    signer_created: i64,
    now: i64,
    at: i64,
) -> Result<(), Error> {
    let Some(created) = sig.created().map(|c| c.timestamp()) else {
        return Ok(());
    };
    let invalid = |reason: String| Err(Error::GpgSignatureInvalid { reason });
    if created < signer_created {
        return invalid(format!(
            "signature created at {created} (unix), before its key ({signer_created})"
        ));
    }
    if created > now.saturating_add(SIG_FUTURE_SKEW_SECS) {
        return invalid(format!("signature created at {created} (unix), in the future"));
    }
    if let Some(exp) = sig.signature_expiration_time().filter(|d| !d.is_zero()) {
        let expired_at = created.saturating_add(exp.num_seconds());
        if is_expired(expired_at, at) {
            return invalid(format!("signature expired at {expired_at} (unix)"));
        }
    }
    Ok(())
}

/// The creation time of the key in `key` that made `sig`: its primary, or
/// a subkey the primary bound for signing. A matching but unusable subkey
/// is the error.
fn signed_by(
    key: &pgp::composed::SignedPublicKey,
    sig: &pgp::packet::Signature,
    data: &[u8],
    at: i64,
) -> Result<Option<i64>, Error> {
    use pgp::types::PublicKeyTrait;
    if sig.verify(&key.primary_key, data).is_ok() {
        return Ok(Some(key.primary_key.created_at().timestamp()));
    }
    let mut rejected: Option<Error> = None;
    for sk in &key.public_subkeys {
        if sig.verify(&sk.key, data).is_err() {
            continue;
        }
        match check_subkey_validity(key, sk, at) {
            Ok(()) => return Ok(Some(sk.key.created_at().timestamp())),
            Err(e) => {
                rejected.get_or_insert(e);
            }
        }
    }
    rejected.map_or(Ok(None), Err)
}

/// rpgp checks no self-signature at parse time, and anyone can append a
/// packet to a keyring, so only signatures that verify count.
fn check_key_validity(
    key: &pgp::composed::SignedPublicKey,
    fingerprint: &str,
    at: i64,
) -> Result<(), Error> {
    let primary = &key.primary_key;
    if key
        .details
        .revocation_signatures
        .iter()
        .any(|s| s.verify_key(primary).is_ok())
    {
        return Err(Error::GpgKeyRevoked {
            fingerprint: fingerprint.to_string(),
        });
    }
    if let Some(exp) = primary_expires_at(key) {
        if is_expired(exp, at) {
            return Err(Error::GpgKeyExpired {
                fingerprint: fingerprint.to_string(),
                expired_at: exp,
            });
        }
    }
    Ok(())
}

/// Expiry from the newest verified self-signature, which supersedes
/// older ones.
fn primary_expires_at(key: &pgp::composed::SignedPublicKey) -> Option<i64> {
    use pgp::types::{PublicKeyTrait, Tag};
    let primary = &key.primary_key;
    let certifications = key.details.users.iter().flat_map(|u| {
        u.signatures.iter().filter(move |s| {
            s.typ() != pgp::packet::SignatureType::CertRevocation
                && s.is_certification()
                && s.verify_certification(primary, Tag::UserId, &u.id).is_ok()
        })
    });
    let direct = key
        .details
        .direct_signatures
        .iter()
        .filter(|s| s.verify_key(primary).is_ok());
    let newest = certifications
        .chain(direct)
        .max_by_key(|s| s.created().copied())?;
    let exp = newest.key_expiration_time().filter(|d| !d.is_zero())?;
    Some((*primary.created_at() + *exp).timestamp())
}

/// A subkey signs for its primary only through a binding the primary
/// made, carrying the sign flag, and not revoked or expired since.
fn check_subkey_validity(
    key: &pgp::composed::SignedPublicKey,
    subkey: &pgp::composed::SignedPublicSubKey,
    at: i64,
) -> Result<(), Error> {
    use pgp::packet::SignatureType;
    use pgp::types::PublicKeyTrait;
    let primary = &key.primary_key;
    let verified = |typ: SignatureType| {
        subkey
            .signatures
            .iter()
            .filter(move |s| s.typ() == typ)
            .filter(|s| s.verify_key_binding(primary, &subkey.key).is_ok())
    };
    let fingerprint = hex::encode(subkey.key.fingerprint().as_bytes());
    if verified(SignatureType::SubkeyRevocation).next().is_some() {
        return Err(Error::GpgKeyRevoked { fingerprint });
    }
    let binding = verified(SignatureType::SubkeyBinding)
        .max_by_key(|s| s.created().copied())
        .ok_or(Error::GpgKeyMissing)?;
    if !binding.key_flags().sign() {
        return Err(Error::GpgKeyNotSigning { fingerprint });
    }
    if let (Some(created), Some(exp)) = (
        binding.created(),
        binding.signature_expiration_time().filter(|d| !d.is_zero()),
    ) {
        let expired_at = (*created + *exp).timestamp();
        if is_expired(expired_at, at) {
            return Err(Error::GpgKeyExpired {
                fingerprint,
                expired_at,
            });
        }
    }
    // RFC 4880 5.2.3.6: a zero key expiration time means never.
    if let Some(exp) = binding.key_expiration_time().filter(|d| !d.is_zero()) {
        let exp = (*subkey.key.created_at() + *exp).timestamp();
        if is_expired(exp, at) {
            return Err(Error::GpgKeyExpired {
                fingerprint,
                expired_at: exp,
            });
        }
    }
    Ok(())
}

fn is_expired(expires_at_unix: i64, now_unix: i64) -> bool {
    expires_at_unix <= now_unix
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Runs before the download, so a bad keyring costs no transfer.
fn load_signing_keys(keyring: &Path) -> Result<Vec<pgp::composed::SignedPublicKey>, Error> {
    let keys = load_keyring(keyring)?;
    if keys.is_empty() {
        return Err(Error::GpgKeyringEmpty {
            path: keyring.display().to_string(),
        });
    }
    Ok(keys)
}

/// Files in a keyring directory that hold no key (a README) are skipped.
fn load_keyring(path: &Path) -> Result<Vec<pgp::composed::SignedPublicKey>, Error> {
    let meta = std::fs::metadata(path).map_err(path_io("gpg keyring", path))?;
    let files = if meta.is_dir() {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(path).map_err(path_io("gpg keyring", path))? {
            let p = entry.map_err(path_io("gpg keyring", path))?.path();
            if p.is_file() {
                files.push(p);
            }
        }
        files
    } else if meta.is_file() {
        vec![path.to_path_buf()]
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for f in &files {
        let bytes = std::fs::read(f).map_err(path_io("gpg keyring", f))?;
        parse_keys(&bytes, &mut out);
    }
    Ok(out)
}

/// A file may hold one or many armored keys, or one binary key.
fn parse_keys(bytes: &[u8], out: &mut Vec<pgp::composed::SignedPublicKey>) {
    use pgp::composed::{Deserializable, SignedPublicKey};
    if let Ok((keys, _)) = SignedPublicKey::from_armor_many(bytes) {
        out.extend(keys.flatten());
    } else if let Ok(k) = SignedPublicKey::from_bytes(bytes) {
        out.push(k);
    }
}

fn path_io<'a>(what: &'static str, path: &'a Path) -> impl FnOnce(std::io::Error) -> Error + 'a {
    move |source| Error::PathIo {
        what,
        path: path.to_path_buf(),
        source,
    }
}

/// The stored bytes and their sha256 must be the wire bytes. ureq's gzip
/// feature decodes any `Content-Encoding: gzip` body, so a server
/// labelling foo.tar.gz that way would hand us the inner tar.
fn http_get(url: &str) -> Result<(ureq::Request, net_proxy::Route), Error> {
    let route = net_proxy::Route::for_url(url)?;
    let builder = system_tls::apply(ureq::AgentBuilder::new())
        .timeout_read(std::time::Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS));
    let req = route.apply(builder).build().get(url).set("Accept-Encoding", "identity");
    Ok((req, route))
}

fn http_error(url: &str, e: ureq::Error, route: &net_proxy::Route) -> Error {
    match e {
        ureq::Error::Status(status, _) => Error::HttpStatus {
            url: url.to_string(),
            status,
        },
        e => Error::Http(format!("{e}{}", route.via())),
    }
}

/// Checksum listings and signatures are small: 4x the largest listing
/// seen upstream (kernel.org's v6.x sha256sums.asc, 250 KB).
const SIDECAR_MAX_BYTES: u64 = 1 << 20;

fn read_capped(
    url: &str,
    reader: impl Read,
    on_err: impl FnOnce(std::io::Error) -> Error,
) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    reader
        .take(SIDECAR_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(on_err)?;
    if buf.len() as u64 > SIDECAR_MAX_BYTES {
        return Err(Error::SidecarTooLarge {
            url: url.to_string(),
            max_bytes: SIDECAR_MAX_BYTES,
        });
    }
    Ok(buf)
}

fn read_body(url: &str, resp: ureq::Response) -> Result<Vec<u8>, Error> {
    read_capped(url, resp.into_reader(), |e| {
        Error::Http(format!("reading body: {e}"))
    })
}

fn read_sidecar_file(url: &str) -> Result<Option<Vec<u8>>, Error> {
    let path = file_url_to_path(url)?;
    match File::open(&path) {
        Ok(f) => read_capped(url, f, path_io("sidecar file", &path)).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(path_io("sidecar file", &path)(e)),
    }
}

/// `absent` names the statuses that mean "no such sidecar".
fn try_fetch_sidecar(
    url: &str,
    allowed_hosts: Option<&[String]>,
    absent: impl Fn(u16) -> bool,
) -> Result<Option<Vec<u8>>, Error> {
    match scheme_of(url)? {
        "http" | "https" => {
            check_host(url, allowed_hosts)?;
            let (req, route) = http_get(url)?;
            match req.call() {
                Ok(resp) => {
                    check_final_host(url, resp.get_url(), allowed_hosts)?;
                    read_body(url, resp).map(Some)
                }
                Err(ureq::Error::Status(s, _)) if absent(s) => Ok(None),
                Err(e) => Err(http_error(url, e, &route)),
            }
        }
        "file" => {
            refuse_file_under_policy(url, allowed_hosts)?;
            read_sidecar_file(url)
        }
        other => Err(Error::UnsupportedScheme(other.to_string())),
    }
}

fn try_fetch_bytes(
    url: &str,
    allowed_hosts: Option<&[String]>,
    sleep: Sleep<'_>,
) -> Result<Option<Vec<u8>>, Error> {
    with_retries(sleep, is_retryable, || try_fetch_sidecar(url, allowed_hosts, |s| s == 404))
}

/// Any 4xx is absent: object stores that deny listing answer a missing key
/// with 403 (crates.io's S3 bucket). Non-UTF-8 is not a listing either.
fn try_fetch_text(
    url: &str,
    allowed_hosts: Option<&[String]>,
    sleep: Sleep<'_>,
) -> Result<Option<String>, Error> {
    let body = with_retries(sleep, is_retryable, || {
        try_fetch_sidecar(url, allowed_hosts, |s| (400..500).contains(&s))
    })?;
    Ok(body.and_then(|b| String::from_utf8(b).ok()))
}

/// GNU (`<hex>  [*]<name>`) or BSD `--tag` (`SHA256 (<name>) = <hex>`)
/// lines; lines that fit neither are skipped.
fn lookup_in_sha256sums(body: &str, filename: &str) -> Option<String> {
    for line in body.lines() {
        let line = line.trim();
        let entry = match line.strip_prefix("SHA256 (") {
            Some(tagged) => tagged.rsplit_once(") = "),
            None => line.split_once(char::is_whitespace).map(|(hex, rest)| {
                (rest.trim_start_matches(|c: char| c.is_whitespace() || c == '*'), hex)
            }),
        };
        let Some((name, hex)) = entry else { continue };
        if name == filename && is_sha256_hex(hex) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

fn sidecar_sha256(body: &str, filename: &str) -> Option<String> {
    lookup_in_sha256sums(body, filename).or_else(|| bare_sha256(body))
}

/// A sidecar holding nothing but the digest.
fn bare_sha256(body: &str) -> Option<String> {
    let mut tokens = body.split_ascii_whitespace();
    match (tokens.next(), tokens.next()) {
        (Some(hex), None) if is_sha256_hex(hex) => Some(hex.to_ascii_lowercase()),
        _ => None,
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn split_url_filename(url: &str) -> Option<(&str, &str)> {
    let url = &url[..url.find(['?', '#']).unwrap_or(url.len())];
    let path_start = url.find("://")? + 3;
    url[path_start..].find('/')?;
    let (parent, file) = url.rsplit_once('/')?;
    (!file.is_empty()).then_some((parent, file))
}

/// A local path has no host to check, so a policy that names hosts
/// admits no file:// source at all.
fn refuse_file_under_policy(url: &str, allowed: Option<&[String]>) -> Result<(), Error> {
    match allowed {
        Some(_) => Err(Error::FileUrlNotAllowed {
            url: url.to_string(),
        }),
        None => Ok(()),
    }
}

/// Enforce a request-URL host policy. No-op when the caller set no
/// policy.
fn check_host(url: &str, allowed: Option<&[String]>) -> Result<(), Error> {
    let Some(list) = allowed else { return Ok(()) };
    let host = url_host(url)?;
    if host_in(list, &host) {
        return Ok(());
    }
    Err(Error::HostNotAllowed { host })
}

/// ureq follows redirects without re-applying our policy; this runs
/// before any body byte is read.
fn check_final_host(
    request_url: &str,
    final_url: &str,
    allowed: Option<&[String]>,
) -> Result<(), Error> {
    if allowed.is_none() {
        return Ok(());
    }
    if scheme_of(request_url)? == "https" && scheme_of(final_url)? != "https" {
        return Err(Error::InsecureRedirect {
            url: final_url.to_string(),
        });
    }
    check_host(final_url, allowed)
}

/// Whether the host of `url` is in `allowed`. [`fetch`] enforces the
/// same policy itself via [`FetchRequest::allowed_hosts`].
pub fn host_allowed(url: &str, allowed: &[String]) -> Result<bool, Error> {
    let host = url_host(url)?;
    Ok(host_in(allowed, &host))
}

fn host_in(allowed: &[String], host: &str) -> bool {
    allowed.iter().any(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .eq_ignore_ascii_case(host)
    })
}

/// Refuses userinfo outright: `http://trusted@evil/` dials `evil`, and no
/// legitimate source URL carries credentials.
fn url_host(url: &str) -> Result<String, Error> {
    let parsed =
        url::Url::parse(url).map_err(|_| Error::InvalidUrl(url.to_string(), "malformed URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidUrl(
            url.to_string(),
            "credentials in URL are not allowed",
        ));
    }
    match parsed.host() {
        Some(url::Host::Domain(d)) => Ok(d.to_ascii_lowercase()),
        Some(url::Host::Ipv4(a)) => Ok(a.to_string()),
        Some(url::Host::Ipv6(a)) => Ok(a.to_string()),
        _ => Err(Error::InvalidUrl(url.to_string(), "empty host")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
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
            allowed_hosts: None,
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
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::Sha256Mismatch { .. }), "got {err:?}");
        assert!(
            !dest.exists(),
            "destination must NOT exist after failed verify"
        );
        let leftovers: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "src.bin")
            .collect();
        assert!(leftovers.is_empty(), "tmp must be cleaned: {leftovers:?}");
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
            allowed_hosts: None,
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
            allowed_hosts: None,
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
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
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
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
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
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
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

    /// Loopback HTTP server on `bind_ip`. `respond(conn_index, path)`
    /// returns the raw response for each connection, which is then closed
    /// so ureq never reuses it. A connection whose request line cannot be
    /// read is skipped.
    fn stub(
        bind_ip: &str,
        mut respond: impl FnMut(usize, &str) -> Vec<u8> + Send + 'static,
    ) -> String {
        use std::io::BufRead;
        let listener = std::net::TcpListener::bind(format!("{bind_ip}:0")).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for (conn, sock) in listener.incoming().enumerate() {
                let Ok(mut sock) = sock else { continue };
                let mut line = String::new();
                if std::io::BufReader::new(&sock).read_line(&mut line).is_err() {
                    continue;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let _ = sock.write_all(&respond(conn, path));
            }
        });
        base
    }

    fn resp(status: u16, extra_headers: &str, body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 {status} X\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn stub_counting(body: &'static [u8]) -> (String, std::sync::Arc<AtomicUsize>) {
        stub_counting_status(200, body)
    }

    /// Reports how many requests it saw, so a test can assert that a
    /// non-retryable failure costs exactly one transfer.
    fn stub_counting_status(
        status: u16,
        body: &'static [u8],
    ) -> (String, std::sync::Arc<AtomicUsize>) {
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        let base = stub("127.0.0.1", move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            resp(status, "", body)
        });
        (base, hits)
    }

    /// A sha256 mismatch is deterministic, so it must cost exactly one
    /// transfer -- retrying it would burn bandwidth and, worse, keep
    /// re-asking a server that is persistently substituting bytes.
    #[test]
    fn a_byte_error_costs_exactly_one_transfer() {
        let body: &'static [u8] = b"bytes that will not match the pin";
        let (base, hits) = stub_counting(body);
        let dir = tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let err = fetch(&FetchRequest {
            url: &format!("{base}/f.tar.xz"),
            verification: Verification::KnownSha256 { sha256: &"0".repeat(64) },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        })
        .unwrap_err();
        assert!(matches!(err, Error::Sha256Mismatch { .. }), "got {err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "a byte error must not be retried");
        assert!(!dest.exists());
    }

    fn counted_fetch(
        status: u16,
        body: &'static [u8],
        max_bytes: Option<u64>,
        verification: Verification<'_>,
    ) -> (Result<FetchResult, Error>, usize, Vec<u64>) {
        let (base, hits) = stub_counting_status(status, body);
        let dir = tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let slept = std::cell::RefCell::new(Vec::new());
        let out = fetch_with_sleep(
            &FetchRequest {
                url: &format!("{base}/f.tar.xz"),
                verification,
                destination: &dest,
                max_bytes,
                allowed_hosts: None,
            },
            |d| slept.borrow_mut().push(d.as_secs()),
        );
        assert_eq!(dest.exists(), out.is_ok());
        (out, hits.load(Ordering::SeqCst), slept.into_inner())
    }

    #[test]
    fn a_size_cap_breach_costs_exactly_one_transfer() {
        let (out, hits, slept) =
            counted_fetch(200, b"more than eight bytes", Some(8), Verification::None);
        assert!(matches!(out, Err(Error::TooLarge { max_bytes: 8 })), "got {out:?}");
        assert_eq!((hits, slept.len()), (1, 0));
    }

    #[test]
    fn a_payload_404_costs_exactly_one_request() {
        let (out, hits, _) = counted_fetch(404, b"", None, Verification::None);
        match out {
            Err(Error::HttpStatus { url, status: 404 }) => assert!(url.ends_with("/f.tar.xz")),
            other => panic!("expected HttpStatus 404, got {other:?}"),
        }
        assert_eq!(hits, 1);
    }

    #[test]
    fn a_payload_503_is_retried_to_the_budget() {
        let (out, hits, slept) = counted_fetch(503, b"", None, Verification::None);
        assert!(matches!(out, Err(Error::HttpStatus { status: 503, .. })), "got {out:?}");
        assert_eq!(hits, DEFAULT_FETCH_ATTEMPTS as usize);
        assert_eq!(slept, [2, 4, 8]);
    }

    /// The keyring is read before anything is downloaded.
    #[test]
    fn a_missing_keyring_costs_no_request() {
        let dir = tempdir().unwrap();
        let keyring = dir.path().join("no-such-keyring.asc");
        let (out, hits, _) = counted_fetch(
            200,
            b"payload",
            None,
            Verification::GpgSig {
                sig_url: "http://127.0.0.1:1/never.sig",
                keyring: &keyring,
                validity: KeyValidity::Now,
            },
        );
        let err = out.unwrap_err();
        assert!(matches!(err, Error::PathIo { what: "gpg keyring", .. }), "got {err:?}");
        let shown = err.to_string();
        assert!(shown.contains("no-such-keyring.asc"), "{shown}");
        assert_eq!(hits, 0);
    }

    /// The counting stub serves the same oversized body for the tarball
    /// and the sidecar: the tarball fits its own cap, the sidecar does not.
    #[test]
    fn an_oversized_http_sidecar_is_refused_once() {
        let big: &'static [u8] = vec![b'a'; SIDECAR_MAX_BYTES as usize + 1].leak();
        let (out, hits, slept) = counted_fetch(200, big, None, Verification::Auto);
        let err = out.unwrap_err();
        match &err {
            Error::SidecarTooLarge { max_bytes, .. } => assert_eq!(*max_bytes, SIDECAR_MAX_BYTES),
            other => panic!("expected SidecarTooLarge, got {other:?}"),
        }
        assert!(err.to_string().contains("/f.tar.xz.sha256"), "{err}");
        assert_eq!((hits, slept.len()), (2, 0));
    }

    #[test]
    fn an_oversized_file_sidecar_is_refused() {
        let tmp = tempdir().unwrap();
        let at_cap = write_payload(tmp.path(), "ok.sha256", &vec![b' '; SIDECAR_MAX_BYTES as usize]);
        let over = write_payload(tmp.path(), "big.sha256", &vec![b' '; SIDECAR_MAX_BYTES as usize + 1]);
        assert!(try_fetch_text(&file_url(&at_cap), None, &|_| {}).unwrap().is_some());
        assert!(matches!(
            try_fetch_text(&file_url(&over), None, &|_| {}),
            Err(Error::SidecarTooLarge { .. })
        ));
        assert!(matches!(
            try_fetch_bytes(&file_url(&over), None, &|_| {}),
            Err(Error::SidecarTooLarge { .. })
        ));
    }

    /// Announces the full Content-Length but closes after a quarter of the
    /// body for the first `bad_responses` connections -- how kernel.org
    /// fails a large transfer -- and serves honestly thereafter.
    fn stub_truncating(body: &'static [u8], bad_responses: usize) -> String {
        stub("127.0.0.1", move |conn, _| {
            let mut r = resp(200, "", body);
            if conn < bad_responses {
                r.truncate(r.len() - (body.len() - body.len() / 4));
            }
            r
        })
    }

    #[test]
    fn retry_delay_doubles_and_is_clamped() {
        assert_eq!(retry_delay(1), std::time::Duration::from_secs(2));
        assert_eq!(retry_delay(2), std::time::Duration::from_secs(4));
        assert_eq!(retry_delay(3), std::time::Duration::from_secs(8));
        // Clamped so a large attempt number cannot shift into an
        // absurd (or panicking) delay.
        assert_eq!(retry_delay(0), std::time::Duration::from_secs(2));
        assert_eq!(retry_delay(99), std::time::Duration::from_secs(64));
    }

    #[test]
    fn transport_errors_retry_and_byte_errors_do_not() {
        assert!(is_retryable(&Error::Http("body closed early".into())));
        for status in [408, 429, 500, 503, 599] {
            let e = Error::HttpStatus { url: "u".into(), status };
            assert!(is_retryable(&e), "{status}");
        }
        for status in [400, 403, 404, 410, 600] {
            let e = Error::HttpStatus { url: "u".into(), status };
            assert!(!is_retryable(&e), "{status}");
        }
        // Local: a missing keyring or a full disk will not heal by itself.
        assert!(!is_retryable(&Error::Io(std::io::Error::other("ENOSPC"))));
        assert!(!is_retryable(&Error::TooLarge { max_bytes: 1 }));
        assert!(!is_retryable(&Error::SidecarTooLarge { url: "u".into(), max_bytes: 1 }));
        // Deterministic: the same server returns the same wrong bytes,
        // and retrying would mask a persistent substitution.
        assert!(!is_retryable(&Error::Sha256Mismatch {
            expected: "a".into(),
            actual: "b".into()
        }));
        assert!(!is_retryable(&Error::VerificationFailed { reason: "x".into() }));
        assert!(!is_retryable(&Error::GpgKeyMissing));
        assert!(!is_retryable(&Error::HostNotAllowed { host: "h".into() }));
        assert!(!is_retryable(&Error::UnsupportedScheme("ftp".into())));
    }

    /// The whole point: a body truncated mid-transfer must not be a hard
    /// failure when a later attempt completes, and the bytes that land
    /// are still the verified ones.
    #[test]
    fn fetch_retries_past_a_truncated_body() {
        let body: &'static [u8] = b"firmware payload that is long enough to truncate";
        let want = hex::encode(Sha256::digest(body));
        let base = stub_truncating(body, 2);
        let dir = tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let slept = std::cell::RefCell::new(Vec::new());
        let got = fetch_with_sleep(
            &FetchRequest {
                url: &format!("{base}/f.tar.xz"),
                verification: Verification::KnownSha256 { sha256: &want },
                destination: &dest,
                max_bytes: None,
                allowed_hosts: None,
            },
            |d| slept.borrow_mut().push(d.as_secs()),
        )
        .expect("third attempt serves the whole body");
        assert_eq!(got.sha256, want);
        assert_eq!(*slept.borrow(), [2, 4]);
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    /// A server that never completes still fails, and fails with the
    /// transport error rather than something invented by the retry loop.
    #[test]
    fn fetch_gives_up_after_the_attempt_budget() {
        let body: &'static [u8] = b"never fully delivered payload for the budget test";
        let want = hex::encode(Sha256::digest(body));
        let base = stub_truncating(body, usize::MAX);
        let dir = tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let slept = std::cell::RefCell::new(Vec::new());
        let err = fetch_with_sleep(
            &FetchRequest {
                url: &format!("{base}/f.tar.xz"),
                verification: Verification::KnownSha256 { sha256: &want },
                destination: &dest,
                max_bytes: None,
                allowed_hosts: None,
            },
            |d| slept.borrow_mut().push(d.as_secs()),
        )
        .unwrap_err();
        assert!(is_retryable(&err), "expected a transport error, got {err:?}");
        assert_eq!(*slept.borrow(), [2, 4, 8]);
        assert!(!dest.exists(), "a failed fetch must leave no destination file");
    }

    /// Serves `routes` (path -> (status, body)) and 404s everything else.
    fn stub_http(routes: Vec<(&'static str, u16, &'static [u8])>) -> String {
        stub("127.0.0.1", move |_, path| {
            let (status, body) = routes
                .iter()
                .find(|(p, _, _)| *p == path)
                .map(|(_, s, b)| (*s, *b))
                .unwrap_or((404, b""));
            resp(status, "", body)
        })
    }

    /// Answers every request with a 302 to `location`. Paired with
    /// `stub_http_on`, this builds a cross-host redirect on loopback:
    /// 127.0.0.1 and 127.0.0.2 are distinct hosts with no DNS involved.
    fn stub_redirect(bind_ip: &str, location: String) -> String {
        stub(bind_ip, move |_, _| resp(302, &format!("Location: {location}\r\n"), b""))
    }

    fn stub_http_on(bind_ip: &str, body: &'static [u8]) -> String {
        stub(bind_ip, move |_, _| resp(200, "", body))
    }

    /// `printf 'gzip-wrapped tarball bytes\n' | gzip -n -9`
    const GZIP_WIRE: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x4b, 0xaf, 0xca, 0x2c, 0xd0,
        0x2d, 0x2f, 0x4a, 0x2c, 0x28, 0x48, 0x4d, 0x51, 0x28, 0x49, 0x2c, 0x4a, 0x4a, 0xcc, 0xc9,
        0x51, 0x48, 0xaa, 0x2c, 0x49, 0x2d, 0xe6, 0x02, 0x00, 0xe5, 0xe1, 0x1b, 0x43, 0x1b, 0x00,
        0x00, 0x00,
    ];

    #[test]
    fn every_request_asks_for_identity_encoding() {
        use std::io::BufRead;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        let body: &'static [u8] = b"tarball\n";
        let listing = format!("{}  f.tar.xz\n", sha256_hex(body));
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { continue };
                let mut reader = std::io::BufReader::new(&sock);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line.to_ascii_lowercase());
                }
                let r = if head.starts_with("get /f.tar.xz.sha256 ") {
                    resp(200, "", listing.as_bytes())
                } else {
                    resp(200, "", body)
                };
                log.lock().unwrap().push(head);
                let _ = sock.write_all(&r);
            }
        });
        let dir = tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        fetch(&FetchRequest {
            url: &format!("{base}/f.tar.xz"),
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        })
        .unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "tarball and sidecar: {seen:?}");
        for head in seen.iter() {
            assert!(head.contains("\r\naccept-encoding: identity\r\n"), "{head}");
        }
    }

    /// The classic `AddEncoding x-gzip .gz` misconfiguration: the
    /// stored file and its sha256 must be the wire bytes, not the
    /// inner tar.
    #[test]
    fn a_gzip_content_encoding_is_stored_as_wire_bytes() {
        let base = stub("127.0.0.1", |_, _| {
            resp(200, "Content-Encoding: x-gzip\r\n", GZIP_WIRE)
        });
        let dir = tempdir().unwrap();
        let dest = dir.path().join("f.tar.gz");
        let want = sha256_hex(GZIP_WIRE);
        let got = fetch(&FetchRequest {
            url: &format!("{base}/f.tar.gz"),
            verification: Verification::KnownSha256 { sha256: &want },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        })
        .unwrap();
        assert_eq!(got.sha256, want);
        assert_eq!(std::fs::read(&dest).unwrap(), GZIP_WIRE);
    }

    /// The blocker: a host on the allow-list 30x-es onto one that is
    /// not, and pre-fix the bytes were streamed, hashed and committed
    /// as if they had come from the host the caller checked.
    #[test]
    fn redirect_off_the_allowed_host_is_refused() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let attacker = stub_http_on("127.0.0.2", b"attacker bytes\n");
        let trusted = stub_redirect("127.0.0.1", format!("{attacker}/final.bin"));
        let allowed = vec!["127.0.0.1".to_string()];

        let url = format!("{trusted}/start.bin");
        let req = FetchRequest {
            url: &url,
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: Some(&allowed),
        };
        match fetch(&req) {
            Err(Error::HostNotAllowed { host }) => assert_eq!(host, "127.0.0.2"),
            other => panic!("expected HostNotAllowed, got {other:?}"),
        }
        assert!(!dest.exists(), "refused bytes must not land at destination");
    }

    /// Same redirect, with the destination host on the list -- the
    /// policy gates the hop, it does not ban redirecting.
    #[test]
    fn redirect_to_an_allowed_host_is_accepted() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let mirror = stub_http_on("127.0.0.2", b"mirror bytes\n");
        let trusted = stub_redirect("127.0.0.1", format!("{mirror}/final.bin"));
        let allowed = vec!["127.0.0.1".to_string(), "127.0.0.2".to_string()];

        let url = format!("{trusted}/start.bin");
        let req = FetchRequest {
            url: &url,
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: Some(&allowed),
        };
        let out = fetch(&req).expect("both hops are allowed");
        assert_eq!(out.size, 13);
        assert!(dest.exists());
    }

    /// With no policy the crate does not invent one -- the caller owns
    /// that decision, and this is the documented `None` behaviour.
    #[test]
    fn redirect_is_unrestricted_when_no_policy_is_set() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let elsewhere = stub_http_on("127.0.0.2", b"elsewhere\n");
        let trusted = stub_redirect("127.0.0.1", format!("{elsewhere}/final.bin"));

        let url = format!("{trusted}/start.bin");
        let req = FetchRequest {
            url: &url,
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        fetch(&req).expect("no policy, no enforcement");
        assert!(dest.exists());
    }

    /// The request URL itself is checked too, so pkg-fetch enforces the
    /// policy rather than trusting the caller ran `host_allowed` first.
    #[test]
    fn request_url_off_the_allowed_host_is_refused_before_connecting() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let allowed = vec!["example.invalid".to_string()];
        let req = FetchRequest {
            url: "http://127.0.0.1:1/never-connected",
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: Some(&allowed),
        };
        match fetch(&req) {
            Err(Error::HostNotAllowed { host }) => assert_eq!(host, "127.0.0.1"),
            other => panic!("expected HostNotAllowed, got {other:?}"),
        }
    }

    #[test]
    fn request_url_with_userinfo_is_refused_before_connecting() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let allowed = vec!["trusted.example".to_string()];
        let req = FetchRequest {
            url: "http://trusted.example:x@127.0.0.1:1/never-connected",
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: Some(&allowed),
        };
        match fetch(&req) {
            Err(Error::InvalidUrl(_, reason)) => assert!(reason.contains("credentials")),
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
        assert!(!dest.exists());
    }

    /// The July redirect fix, bypassed by putting the allowed host in the
    /// Location's userinfo: ureq dials the real host after the `@`.
    #[test]
    fn redirect_with_allowed_host_in_userinfo_is_refused() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let attacker = stub_http_on("127.0.0.1", b"attacker bytes\n");
        let attacker_authority = attacker.strip_prefix("http://").unwrap();
        let trusted = stub_redirect(
            "127.0.0.2",
            format!("http://127.0.0.2:x@{attacker_authority}/final.bin"),
        );
        let allowed = vec!["127.0.0.2".to_string()];

        let url = format!("{trusted}/start.bin");
        let req = FetchRequest {
            url: &url,
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: Some(&allowed),
        };
        match fetch(&req) {
            Err(Error::InvalidUrl(u, reason)) => {
                assert!(u.contains(attacker_authority), "{u}");
                assert!(reason.contains("credentials"));
            }
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
        assert!(!dest.exists(), "refused bytes must not land at destination");
    }

    #[test]
    fn https_to_http_redirect_is_refused_under_a_policy() {
        let allowed = vec!["a.example".to_string(), "b.example".to_string()];
        match check_final_host("https://a.example/f", "http://b.example/f", Some(&allowed)) {
            Err(Error::InsecureRedirect { url }) => assert_eq!(url, "http://b.example/f"),
            other => panic!("expected InsecureRedirect, got {other:?}"),
        }
        check_final_host("https://a.example/f", "https://b.example/f", Some(&allowed)).unwrap();
        check_final_host("http://a.example/f", "https://b.example/f", Some(&allowed)).unwrap();
        check_final_host("http://a.example/f", "http://b.example/f", Some(&allowed)).unwrap();
        check_final_host("https://a.example/f", "http://evil/f", None).unwrap();
    }

    #[test]
    fn file_url_is_refused_under_a_policy() {
        let tmp = tempdir().unwrap();
        let src = write_payload(tmp.path(), "src.bin", b"local\n");
        let dest = tmp.path().join("dest.bin");
        let allowed = vec!["127.0.0.1".to_string()];
        let url = format!("file://{}", src.display());
        let req = FetchRequest {
            url: &url,
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: Some(&allowed),
        };
        match fetch(&req) {
            Err(Error::FileUrlNotAllowed { url: u }) => assert_eq!(u, url),
            other => panic!("expected FileUrlNotAllowed, got {other:?}"),
        }
        assert!(!dest.exists());
    }

    #[test]
    fn file_sidecars_are_refused_under_a_policy() {
        let tmp = tempdir().unwrap();
        let sig = write_payload(tmp.path(), "p.sig", b"not read\n");
        let sums = write_payload(tmp.path(), "SHA256SUMS", b"not read\n");
        let allowed = vec!["127.0.0.1".to_string()];
        for u in [
            format!("file://{}", sig.display()),
            format!("file://{}", sums.display()),
        ] {
            assert!(matches!(
                try_fetch_bytes(&u, Some(&allowed), &|_| {}),
                Err(Error::FileUrlNotAllowed { .. })
            ));
            assert!(matches!(
                try_fetch_text(&u, Some(&allowed), &|_| {}),
                Err(Error::FileUrlNotAllowed { .. })
            ));
            assert!(try_fetch_bytes(&u, None, &|_| {}).unwrap().is_some());
        }
    }

    /// A 127.0.0.1 server holding the tarball, with `redirected` answering
    /// 302 to an attacker on 127.0.0.2.
    fn trusted_with_one_redirect(
        body: &'static [u8],
        redirected: &'static str,
    ) -> String {
        let attacker = stub_http_on("127.0.0.2", b"attacker bytes\n");
        stub("127.0.0.1", move |_, path| {
            if path == redirected {
                resp(302, &format!("Location: {attacker}{path}\r\n"), b"")
            } else if path == "/p.tar.gz" {
                resp(200, "", body)
            } else {
                resp(404, "", b"")
            }
        })
    }

    fn fetch_under_policy(url: &str, verification: Verification<'_>) -> Result<FetchResult, Error> {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let allowed = vec!["127.0.0.1".to_string()];
        let out = fetch_with_sleep(
            &FetchRequest {
                url,
                verification,
                destination: &dest,
                max_bytes: None,
                allowed_hosts: Some(&allowed),
            },
            |_| {},
        );
        assert_eq!(dest.exists(), out.is_ok());
        out
    }

    #[test]
    fn auto_sidecar_redirected_off_the_allowed_host_is_refused() {
        let base = trusted_with_one_redirect(P_BODY, "/p.tar.gz.sha256");
        match fetch_under_policy(&format!("{base}/p.tar.gz"), Verification::Auto) {
            Err(Error::HostNotAllowed { host }) => assert_eq!(host, "127.0.0.2"),
            other => panic!("expected HostNotAllowed, got {other:?}"),
        }
    }

    #[test]
    fn gpg_signature_redirected_off_the_allowed_host_is_refused() {
        let tmp = tempdir().unwrap();
        let (_, armored) = make_test_key();
        let keyring = write_payload(tmp.path(), "k.asc", armored.as_bytes());
        let base = trusted_with_one_redirect(P_BODY, "/p.tar.gz.sig");
        let sig_url = format!("{base}/p.tar.gz.sig");
        let verification = Verification::GpgSig {
            sig_url: &sig_url,
            keyring: &keyring,
            validity: KeyValidity::Now,
        };
        match fetch_under_policy(&format!("{base}/p.tar.gz"), verification) {
            Err(Error::HostNotAllowed { host }) => assert_eq!(host, "127.0.0.2"),
            other => panic!("expected HostNotAllowed, got {other:?}"),
        }
    }

    #[test]
    fn gpg_signature_over_http_verifies_and_a_404_is_not_found() {
        let tmp = tempdir().unwrap();
        let (secret, armored) = make_test_key();
        let keyring = write_payload(tmp.path(), "k.asc", armored.as_bytes());
        let sig = leak(sign_detached(&secret, P_BODY));
        let base = stub_http(vec![("/p.tar.gz", 200, P_BODY), ("/p.tar.gz.sig", 200, sig)]);
        let url = format!("{base}/p.tar.gz");

        let sig_url = format!("{base}/p.tar.gz.sig");
        let verification = Verification::GpgSig {
            sig_url: &sig_url,
            keyring: &keyring,
            validity: KeyValidity::Now,
        };
        let out = fetch_under_policy(&url, verification).unwrap();
        assert!(matches!(out.verification, VerificationOutcome::Verified { method: "gpg_sig", .. }));

        let missing = format!("{base}/p.tar.gz.asc");
        let verification = Verification::GpgSig {
            sig_url: &missing,
            keyring: &keyring,
            validity: KeyValidity::Now,
        };
        match fetch_under_policy(&url, verification) {
            Err(Error::GpgSignatureInvalid { reason }) => {
                assert!(reason.contains("signature URL not found"), "{reason}")
            }
            other => panic!("expected GpgSignatureInvalid, got {other:?}"),
        }
    }

    /// Serves the payload at /p.tar.gz and answers `side` with 503 for the
    /// first `fails` requests, then `body`. Counts requests per path.
    fn stub_flaky_sidecar(
        side: &'static str,
        fails: usize,
        body: &'static [u8],
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&log);
        let base = stub("127.0.0.1", move |_, path| {
            let mut seen = seen.lock().unwrap();
            seen.push(path.to_string());
            let n = seen.iter().filter(|p| *p == path).count();
            match path {
                "/p.tar.gz" => resp(200, "", P_BODY),
                p if p == side && n <= fails => resp(503, "", b""),
                p if p == side => resp(200, "", body),
                _ => resp(404, "", b""),
            }
        });
        (base, log)
    }

    fn hits(log: &std::sync::Mutex<Vec<String>>, path: &str) -> usize {
        log.lock().unwrap().iter().filter(|p| *p == path).count()
    }

    /// A 650 MB payload must not be streamed again because its 1 KB
    /// sidecar blipped.
    #[test]
    fn a_failing_sidecar_is_retried_without_the_payload() {
        let (base, log) = stub_flaky_sidecar("/p.tar.gz.sha256", usize::MAX, b"");
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let slept = std::cell::RefCell::new(Vec::new());
        let out = fetch_with_sleep(
            &FetchRequest {
                url: &format!("{base}/p.tar.gz"),
                verification: Verification::Auto,
                destination: &dest,
                max_bytes: None,
                allowed_hosts: None,
            },
            |d| slept.borrow_mut().push(d.as_secs()),
        );
        assert!(matches!(out, Err(Error::HttpStatus { status: 503, .. })), "got {out:?}");
        assert_eq!(hits(&log, "/p.tar.gz"), 1);
        assert_eq!(hits(&log, "/p.tar.gz.sha256"), DEFAULT_FETCH_ATTEMPTS as usize);
        assert_eq!(*slept.borrow(), [2, 4, 8]);
        assert!(!dest.exists());
    }

    #[test]
    fn a_signature_that_recovers_verifies_after_one_payload_fetch() {
        let tmp = tempdir().unwrap();
        let (secret, armored) = make_test_key();
        let keyring = write_payload(tmp.path(), "k.asc", armored.as_bytes());
        let sig = leak(sign_detached(&secret, P_BODY));
        let (base, log) = stub_flaky_sidecar("/p.tar.gz.sig", 2, sig);
        let sig_url = format!("{base}/p.tar.gz.sig");
        let out = fetch_under_policy(
            &format!("{base}/p.tar.gz"),
            Verification::GpgSig {
                sig_url: &sig_url,
                keyring: &keyring,
                validity: KeyValidity::Now,
            },
        )
        .unwrap();
        assert!(matches!(out.verification, VerificationOutcome::Verified { method: "gpg_sig", .. }));
        assert_eq!(hits(&log, "/p.tar.gz"), 1);
        assert_eq!(hits(&log, "/p.tar.gz.sig"), 3);
    }

    /// A 5xx on a sidecar is a server fault, not an absent checksum.
    #[test]
    fn auto_sidecar_5xx_is_an_error_not_absent() {
        let base = stub_http(vec![("/p.tar.gz", 200, P_BODY), ("/p.tar.gz.sha256", 500, b"")]);
        match fetch_under_policy(&format!("{base}/p.tar.gz"), Verification::Auto) {
            Err(Error::HttpStatus { status: 500, url }) => assert!(url.ends_with(".sha256")),
            other => panic!("expected HttpStatus 500, got {other:?}"),
        }
    }

    /// An object store that denies listing answers a missing sibling
    /// with 403, not 404 (crates.io's S3 bucket). The Auto probe must
    /// read that as "absent" and keep going to the actionable
    /// "no checksum source" verdict, not abort on an HTTP error.
    #[test]
    fn auto_treats_403_sibling_as_absent() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let base = stub_http(
            vec![
                ("/crates/thing-1.0.crate", 200, b"payload\n"),
                ("/crates/thing-1.0.crate.sha256", 403, b"AccessDenied"),
                ("/crates/SHA256SUMS", 403, b"AccessDenied"),
                ("/crates/sha256sums", 403, b"AccessDenied"),
            ],
        );

        let req = FetchRequest {
            url: &format!("{base}/crates/thing-1.0.crate"),
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        match fetch(&req).unwrap_err() {
            Error::VerificationFailed { reason } => {
                assert!(reason.contains("no sibling .sha256"), "{reason}");
            }
            other => panic!("expected VerificationFailed, got {other:?}"),
        }
        assert!(!dest.exists());
    }

    /// A sibling that is genuinely present over HTTP still verifies --
    /// the 4xx relaxation must not swallow good checksums.
    #[test]
    fn auto_finds_sibling_sha256_over_http() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        const BODY: &[u8] = b"payload\n";
        const SUM: &[u8] = b"d4e4877bac978b7952f0d544fc52ebff5411d351d129f1f056fa43f11da9af2b";
        assert_eq!(sha256_hex(BODY).as_bytes(), SUM);
        let base = stub_http(
            vec![("/p.tar.gz", 200, BODY), ("/p.tar.gz.sha256", 200, SUM)],
        );
        let req = FetchRequest {
            url: &format!("{base}/p.tar.gz"),
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        match fetch(&req).unwrap().verification {
            VerificationOutcome::Verified { method, .. } => assert_eq!(method, "sibling_sha256"),
            other => panic!("expected Verified, got {other:?}"),
        }
        assert_eq!(std::fs::read(&dest).unwrap(), BODY);
    }

    const P_BODY: &[u8] = b"payload\n";
    const P_SUM: &str = "d4e4877bac978b7952f0d544fc52ebff5411d351d129f1f056fa43f11da9af2b";

    fn auto_over(routes: Vec<(&'static str, u16, &'static [u8])>, path: &str) -> Result<&'static str, Error> {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("dest.bin");
        let base = stub_http(routes);
        let out = fetch(&FetchRequest {
            url: &format!("{base}{path}"),
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        })?;
        match out.verification {
            VerificationOutcome::Verified { method, .. } => Ok(method),
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    fn leak(s: String) -> &'static [u8] {
        Box::leak(s.into_boxed_str()).as_bytes()
    }

    #[test]
    fn auto_soft_404_sidecar_falls_through_to_sha256sums() {
        let sums = leak(format!("{P_SUM}  p.tar.gz\n"));
        let method = auto_over(
            vec![
                ("/p.tar.gz", 200, P_BODY),
                ("/p.tar.gz.sha256", 200, b"<!DOCTYPE html><html>Not Found</html>"),
                ("/SHA256SUMS", 200, sums),
            ],
            "/p.tar.gz",
        )
        .unwrap();
        assert_eq!(method, "sha256sums");
    }

    #[test]
    fn auto_non_utf8_sidecar_is_absent() {
        let sums = leak(format!("{P_SUM}  p.tar.gz\n"));
        let method = auto_over(
            vec![
                ("/p.tar.gz", 200, P_BODY),
                ("/p.tar.gz.sha256", 200, b"\xff\xfe\x00binary"),
                ("/SHA256SUMS", 200, sums),
            ],
            "/p.tar.gz",
        )
        .unwrap();
        assert_eq!(method, "sha256sums");
    }

    #[test]
    fn auto_reads_a_bsd_tag_sidecar() {
        let tagged = leak(format!("SHA256 (p.tar.gz) = {P_SUM}\n"));
        let method = auto_over(
            vec![("/p.tar.gz", 200, P_BODY), ("/p.tar.gz.sha256", 200, tagged)],
            "/p.tar.gz",
        )
        .unwrap();
        assert_eq!(method, "sibling_sha256");
    }

    /// The stub routes on the raw request path, so `.sha256` is only found
    /// if it was built without the query.
    #[test]
    fn auto_builds_the_sidecar_url_without_the_query() {
        let method = auto_over(
            vec![
                ("/p.tar.gz?raw=1", 200, P_BODY),
                ("/p.tar.gz.sha256", 200, P_SUM.as_bytes()),
            ],
            "/p.tar.gz?raw=1",
        )
        .unwrap();
        assert_eq!(method, "sibling_sha256");
    }

    #[test]
    fn auto_sidecar_for_another_file_is_absent() {
        let other = leak(format!("{P_SUM}  other.tar.gz\n"));
        let err = auto_over(
            vec![("/p.tar.gz", 200, P_BODY), ("/p.tar.gz.sha256", 200, other)],
            "/p.tar.gz",
        )
        .unwrap_err();
        assert!(matches!(err, Error::VerificationFailed { .. }), "got {err:?}");
    }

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

    fn sign_detached(signing_key: &impl pgp::types::SecretKeyTrait, data: &[u8]) -> String {
        sign_detached_as(pgp::packet::SignatureType::Binary, signing_key, data)
    }

    fn sign_detached_as(
        typ: pgp::packet::SignatureType,
        signing_key: &impl pgp::types::SecretKeyTrait,
        data: &[u8],
    ) -> String {
        sign_with_hash(typ, pgp::crypto::hash::HashAlgorithm::SHA2_256, signing_key, data)
    }

    fn sign_with_hash(
        typ: pgp::packet::SignatureType,
        hash: pgp::crypto::hash::HashAlgorithm,
        signing_key: &impl pgp::types::SecretKeyTrait,
        data: &[u8],
    ) -> String {
        use pgp::composed::{ArmorOptions, StandaloneSignature};
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};

        let mut cfg = SignatureConfig::v4(typ, signing_key.algorithm(), hash);
        cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
            std::time::SystemTime::now().into(),
        ))];
        cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
            signing_key.key_id(),
        ))];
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
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified {
                method,
                source,
                sig_created,
            } => {
                assert_eq!(*method, "gpg_sig");
                assert!(source.starts_with("gpg:"), "got {source}");
                // sign_detached stamps a SignatureCreationTime
                // subpacket, so the attestation carries it forward.
                let created = sig_created.as_deref().expect("sig_created present");
                let created = chrono::DateTime::parse_from_rfc3339(created).unwrap();
                let age = chrono::Utc::now().signed_duration_since(created);
                assert!(age.num_seconds().abs() < 60, "sig_created {created} is not now");
            }
            other => panic!("expected Verified, got {other:?}"),
        }
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn gpg_sig_tampered_data_is_rejected() {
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
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
        assert!(
            !dest.exists(),
            "destination must not exist after verify fail"
        );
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
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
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
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(
            matches!(err, Error::GpgSignatureInvalid { .. }),
            "got {err:?}"
        );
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
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::GpgKeyringEmpty { .. }), "got {err:?}");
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
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let r = fetch(&req).unwrap();
        match &r.verification {
            VerificationOutcome::Verified { method, .. } => assert_eq!(*method, "gpg_sig"),
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    fn signed_public(
        signing_key: &pgp::composed::SignedSecretKey,
    ) -> pgp::composed::SignedPublicKey {
        use pgp::types::SecretKeyTrait;
        let mut rng = rand::thread_rng();
        signing_key
            .public_key()
            .sign(&mut rng, signing_key, String::new)
            .unwrap()
    }

    #[test]
    fn is_expired_compares_against_now() {
        assert!(is_expired(100, 200), "past expiry is expired");
        assert!(is_expired(100, 100), "expiring exactly now is expired");
        assert!(!is_expired(200, 100), "future expiry is valid");
    }

    /// Primary and subkey are both created two days back, so a binding
    /// or self-signature with a one-hour expiry is already expired.
    fn make_test_key_with_subkey(
        sign_flag: bool,
    ) -> (pgp::composed::SignedSecretKey, pgp::composed::SignedPublicKey) {
        use pgp::composed::{KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
        use pgp::crypto::hash::HashAlgorithm;
        use smallvec::smallvec;

        let created = chrono::Utc::now() - chrono::Duration::days(2);
        let created = chrono::DateTime::from_timestamp(created.timestamp(), 0).unwrap();
        let mut rng = rand::thread_rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::EdDSALegacy)
            .can_certify(true)
            .primary_user_id("pkg-fetch subkey test <test@example.invalid>".into())
            .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
            .created_at(created)
            .subkey(
                SubkeyParamsBuilder::default()
                    .key_type(KeyType::EdDSALegacy)
                    .can_sign(sign_flag)
                    .can_authenticate(!sign_flag)
                    .created_at(created)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let secret = params.generate(&mut rng).unwrap();
        let signed_secret = secret.sign(&mut rng, String::new).unwrap();
        let public = signed_public(&signed_secret);
        (signed_secret, public)
    }

    fn fpr_of(key: &impl pgp::types::PublicKeyTrait) -> String {
        hex::encode(key.fingerprint().as_bytes())
    }

    fn sig_config(
        typ: pgp::packet::SignatureType,
        issuer: &pgp::composed::SignedSecretKey,
        created: chrono::DateTime<chrono::Utc>,
        extra: Vec<pgp::packet::SubpacketData>,
    ) -> pgp::packet::SignatureConfig {
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;
        let mut cfg = SignatureConfig::v4(typ, issuer.algorithm(), HashAlgorithm::SHA2_256);
        let created = chrono::DateTime::from_timestamp(created.timestamp(), 0).unwrap();
        cfg.hashed_subpackets = std::iter::once(SubpacketData::SignatureCreationTime(created))
            .chain(extra)
            .map(Subpacket::regular)
            .collect();
        cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
            issuer.key_id(),
        ))];
        cfg
    }

    /// A SubkeyBinding or SubkeyRevocation over `subkey`, made by `signer`.
    fn subkey_sig(
        typ: pgp::packet::SignatureType,
        signer: &pgp::composed::SignedSecretKey,
        subkey: &pgp::packet::PublicSubkey,
        created: chrono::DateTime<chrono::Utc>,
        expiry: Option<chrono::Duration>,
    ) -> pgp::packet::Signature {
        use pgp::packet::{KeyFlags, SubpacketData};
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut extra = vec![SubpacketData::KeyFlags(flags.into())];
        extra.extend(expiry.map(SubpacketData::KeyExpirationTime));
        sig_config(typ, signer, created, extra)
            .sign_key_binding(signer, String::new, subkey)
            .unwrap()
    }

    /// Fetch a file signed by `signer` against a keyring holding `key`.
    fn gpg_fetch_with(
        key: &pgp::composed::SignedPublicKey,
        signer: &impl pgp::types::SecretKeyTrait,
    ) -> Result<FetchResult, Error> {
        let body = b"subkey-signed release\n";
        gpg_fetch_raw(key, body, &sign_detached(signer, body))
    }

    #[test]
    fn gpg_sig_by_bound_signing_subkey_verifies_as_the_primary() {
        let (secret, public) = make_test_key_with_subkey(true);
        let out = gpg_fetch_with(&public, &secret.secret_subkeys[0].key).unwrap();
        match out.verification {
            VerificationOutcome::Verified { source, .. } => {
                assert_eq!(source, format!("gpg:{}", fpr_of(&public.primary_key)));
            }
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn gpg_sig_by_another_keys_subkey_is_missing() {
        let (_, public) = make_test_key_with_subkey(true);
        let (other, _) = make_test_key_with_subkey(true);
        let err = gpg_fetch_with(&public, &other.secret_subkeys[0].key).unwrap_err();
        assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
    }

    /// rpgp drops a signature-less subkey while parsing a keyring, so
    /// this reaches the guard in memory rather than through a file.
    #[test]
    fn unbound_subkey_is_missing() {
        let (_, mut public) = make_test_key_with_subkey(true);
        public.public_subkeys[0].signatures.clear();
        let err = check_subkey_validity(&public, &public.public_subkeys[0], unix_now()).unwrap_err();
        assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
    }

    /// The attack: an attacker-held subkey spliced under the genuine
    /// primary, with a binding the primary never made.
    #[test]
    fn gpg_sig_by_subkey_with_forged_binding_is_missing() {
        use pgp::packet::SignatureType;
        let (_, mut public) = make_test_key_with_subkey(true);
        let (attacker, attacker_public) = make_test_key_with_subkey(true);
        let mut spliced = attacker_public.public_subkeys[0].clone();
        spliced.signatures = vec![subkey_sig(
            SignatureType::SubkeyBinding,
            &attacker,
            &spliced.key,
            chrono::Utc::now(),
            None,
        )];
        public.public_subkeys = vec![spliced];
        let err = gpg_fetch_with(&public, &attacker.secret_subkeys[0].key).unwrap_err();
        assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
    }

    #[test]
    fn gpg_sig_by_revoked_subkey_is_rejected() {
        use pgp::packet::SignatureType;
        let (secret, mut public) = make_test_key_with_subkey(true);
        let sk = &mut public.public_subkeys[0];
        let revocation = subkey_sig(
            SignatureType::SubkeyRevocation,
            &secret,
            &sk.key,
            chrono::Utc::now(),
            None,
        );
        sk.signatures.push(revocation);
        let subkey_fpr = fpr_of(&sk.key);
        match gpg_fetch_with(&public, &secret.secret_subkeys[0].key) {
            Err(Error::GpgKeyRevoked { fingerprint }) => assert_eq!(fingerprint, subkey_fpr),
            other => panic!("expected GpgKeyRevoked, got {other:?}"),
        }
    }

    #[test]
    fn forged_subkey_revocation_is_ignored() {
        use pgp::packet::SignatureType;
        let (secret, mut public) = make_test_key_with_subkey(true);
        let (other, _) = make_test_key_with_subkey(true);
        let sk = &mut public.public_subkeys[0];
        let forged = subkey_sig(
            SignatureType::SubkeyRevocation,
            &other,
            &sk.key,
            chrono::Utc::now(),
            None,
        );
        sk.signatures.push(forged);
        gpg_fetch_with(&public, &secret.secret_subkeys[0].key).unwrap();
    }

    #[test]
    fn gpg_sig_by_subkey_without_sign_flag_is_rejected() {
        let (secret, public) = make_test_key_with_subkey(false);
        let subkey_fpr = fpr_of(&public.public_subkeys[0].key);
        match gpg_fetch_with(&public, &secret.secret_subkeys[0].key) {
            Err(Error::GpgKeyNotSigning { fingerprint }) => assert_eq!(fingerprint, subkey_fpr),
            other => panic!("expected GpgKeyNotSigning, got {other:?}"),
        }
    }

    /// The newest verified binding governs: a re-binding that drops the
    /// expiry revives the subkey, and one that adds an expiry ends it.
    #[test]
    fn newest_subkey_binding_decides_expiry() {
        use pgp::packet::SignatureType;
        let now = chrono::Utc::now();
        let hour = Some(chrono::Duration::hours(1));
        let (secret, public) = make_test_key_with_subkey(true);
        let bind = |created, expiry| {
            subkey_sig(
                SignatureType::SubkeyBinding,
                &secret,
                &public.public_subkeys[0].key,
                created,
                expiry,
            )
        };
        let yesterday = now - chrono::Duration::days(1);

        let mut expired = public.clone();
        expired.public_subkeys[0].signatures = vec![bind(yesterday, None), bind(now, hour)];
        let err = gpg_fetch_with(&expired, &secret.secret_subkeys[0].key).unwrap_err();
        assert!(matches!(err, Error::GpgKeyExpired { .. }), "got {err:?}");

        let mut renewed = public.clone();
        renewed.public_subkeys[0].signatures = vec![bind(yesterday, hour), bind(now, None)];
        gpg_fetch_with(&renewed, &secret.secret_subkeys[0].key).unwrap();

        // Created two days back, a three-day expiry still has a day left.
        let mut extended = public.clone();
        let three_days = Some(chrono::Duration::days(3));
        extended.public_subkeys[0].signatures = vec![bind(now, three_days)];
        gpg_fetch_with(&extended, &secret.secret_subkeys[0].key).unwrap();

        let mut zero = public.clone();
        zero.public_subkeys[0].signatures = vec![bind(now, Some(chrono::Duration::zero()))];
        gpg_fetch_with(&zero, &secret.secret_subkeys[0].key).unwrap();
    }

    /// Fetch `body` against `key` with `sig_armored` as the .sig.
    fn gpg_fetch_raw(
        key: &pgp::composed::SignedPublicKey,
        body: &[u8],
        sig_armored: &str,
    ) -> Result<FetchResult, Error> {
        use pgp::composed::ArmorOptions;
        let armored = key.to_armored_string(ArmorOptions::default()).unwrap();
        gpg_fetch_files(armored.as_bytes(), false, body, sig_armored.as_bytes())
    }

    /// The keyring bytes go in a single file, or into a directory of keys.
    fn gpg_fetch_files(
        keyring_bytes: &[u8],
        keyring_in_dir: bool,
        body: &[u8],
        sig: &[u8],
    ) -> Result<FetchResult, Error> {
        gpg_fetch_files_at(keyring_bytes, keyring_in_dir, body, sig, KeyValidity::Now)
    }

    fn gpg_fetch_files_at(
        keyring_bytes: &[u8],
        keyring_in_dir: bool,
        body: &[u8],
        sig: &[u8],
        validity: KeyValidity,
    ) -> Result<FetchResult, Error> {
        let tmp = tempdir().unwrap();
        let src = write_payload(tmp.path(), "src.bin", body);
        let keyring = if keyring_in_dir {
            let dir = tmp.path().join("keys");
            std::fs::create_dir(&dir).unwrap();
            write_payload(&dir, "upstream.gpg", keyring_bytes);
            dir
        } else {
            write_payload(tmp.path(), "keyring.gpg", keyring_bytes)
        };
        let sig_path = write_payload(tmp.path(), "src.bin.sig", sig);
        let dest = tmp.path().join("dest.bin");
        let out = fetch(&FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&sig_path),
                keyring: &keyring,
                validity,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        });
        assert_eq!(dest.exists(), out.is_ok());
        out
    }

    fn binary_detached_sig(signing_key: &impl pgp::types::SecretKeyTrait, data: &[u8]) -> Vec<u8> {
        use pgp::composed::{Deserializable, StandaloneSignature};
        use pgp::ser::Serialize;
        let armored = sign_detached(signing_key, data);
        let (sig, _) = StandaloneSignature::from_armor_single(armored.as_bytes()).unwrap();
        sig.to_bytes().unwrap()
    }

    #[test]
    fn binary_signature_and_binary_keyring_verify() {
        use pgp::ser::Serialize;
        let (secret, public) = make_test_key_with_subkey(true);
        let body = b"binary formats\n";
        let sig = binary_detached_sig(&secret.secret_subkeys[0].key, body);
        let keyring = public.to_bytes().unwrap();
        assert_ne!(sig.first(), Some(&b'-'), "fixture must not be armored");
        for in_dir in [false, true] {
            let out = gpg_fetch_files(&keyring, in_dir, body, &sig).unwrap();
            assert!(matches!(out.verification, VerificationOutcome::Verified { .. }));
        }
    }

    #[test]
    fn unparseable_signature_is_invalid() {
        use pgp::ser::Serialize;
        let (_, public) = make_test_key_with_subkey(true);
        let keyring = public.to_bytes().unwrap();
        match gpg_fetch_files(&keyring, false, b"body", b"\x00\xffnot a signature") {
            Err(Error::GpgSignatureInvalid { reason }) => {
                assert!(reason.contains("could not parse"), "{reason}")
            }
            other => panic!("expected GpgSignatureInvalid, got {other:?}"),
        }
    }

    /// rpgp hashes only the first data byte for these types, so one such
    /// signature from upstream would vouch for every gzip tarball.
    #[test]
    fn one_byte_signature_types_are_refused() {
        use pgp::packet::SignatureType;
        let (secret, public) = make_test_key_with_subkey(true);
        for typ in [SignatureType::Standalone, SignatureType::Timestamp] {
            let sig = sign_detached_as(typ, &secret.secret_subkeys[0].key, b"\x1fsigned");
            match gpg_fetch_raw(&public, b"\x1fsubstituted tarball", &sig) {
                Err(Error::GpgSignatureInvalid { reason }) => {
                    assert!(reason.contains("signature type"), "{reason}")
                }
                other => panic!("{typ:?}: expected GpgSignatureInvalid, got {other:?}"),
            }
        }
    }

    /// A Binary signature over `body` by `signer`'s primary, made at
    /// `created` with `extra` hashed subpackets.
    fn sig_at(
        signer: &pgp::composed::SignedSecretKey,
        body: &[u8],
        created: chrono::DateTime<chrono::Utc>,
        extra: Vec<pgp::packet::SubpacketData>,
    ) -> String {
        use pgp::composed::{ArmorOptions, StandaloneSignature};
        let sig = sig_config(pgp::packet::SignatureType::Binary, signer, created, extra)
            .sign(signer, String::new, std::io::Cursor::new(body))
            .unwrap();
        StandaloneSignature::new(sig)
            .to_armored_string(ArmorOptions::default())
            .unwrap()
    }

    /// The key is created two days back.
    #[test]
    fn signature_times_the_signer_set_are_honoured() {
        use pgp::packet::SubpacketData;
        let now = chrono::Utc::now();
        let (secret, public) = make_test_key_with_subkey(true);
        let body = b"timed release\n";
        let refused = |sig: String, want: &str| match gpg_fetch_raw(&public, body, &sig) {
            Err(Error::GpgSignatureInvalid { reason }) => assert!(reason.contains(want), "{reason}"),
            other => panic!("expected GpgSignatureInvalid ({want}), got {other:?}"),
        };
        let second = chrono::Duration::seconds(1);
        let hour_ago = now - chrono::Duration::hours(1);
        refused(
            sig_at(&secret, body, hour_ago, vec![SubpacketData::SignatureExpirationTime(second)]),
            "signature expired",
        );
        refused(sig_at(&secret, body, now - chrono::Duration::days(3), vec![]), "before its key");
        refused(sig_at(&secret, body, now + chrono::Duration::days(2), vec![]), "in the future");

        let lasting = vec![SubpacketData::SignatureExpirationTime(chrono::Duration::days(1))];
        gpg_fetch_raw(&public, body, &sig_at(&secret, body, hour_ago, lasting)).unwrap();
        let never = vec![SubpacketData::SignatureExpirationTime(chrono::Duration::zero())];
        gpg_fetch_raw(&public, body, &sig_at(&secret, body, hour_ago, never)).unwrap();
        gpg_fetch_raw(&public, body, &sig_at(&secret, body, now + chrono::Duration::hours(1), vec![]))
            .unwrap();
    }

    #[test]
    fn an_expired_subkey_binding_signature_is_refused() {
        use pgp::packet::{KeyFlags, SignatureType, SubpacketData};
        let (secret, mut public) = make_test_key_with_subkey(true);
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let extra = vec![
            SubpacketData::KeyFlags(flags.into()),
            SubpacketData::SignatureExpirationTime(chrono::Duration::seconds(1)),
        ];
        let binding = sig_config(
            SignatureType::SubkeyBinding,
            &secret,
            chrono::Utc::now() - chrono::Duration::hours(1),
            extra,
        )
        .sign_key_binding(&secret, String::new, &public.public_subkeys[0].key)
        .unwrap();
        public.public_subkeys[0].signatures = vec![binding];
        let err = gpg_fetch_with(&public, &secret.secret_subkeys[0].key).unwrap_err();
        assert!(matches!(err, Error::GpgKeyExpired { .. }), "got {err:?}");
    }

    #[test]
    fn a_subkey_binding_signature_inside_its_lifetime_holds() {
        use pgp::packet::{KeyFlags, SignatureType, SubpacketData};
        let (secret, mut public) = make_test_key_with_subkey(true);
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let extra = vec![
            SubpacketData::KeyFlags(flags.into()),
            SubpacketData::SignatureExpirationTime(chrono::Duration::days(3)),
        ];
        let binding = sig_config(SignatureType::SubkeyBinding, &secret, chrono::Utc::now(), extra)
            .sign_key_binding(&secret, String::new, &public.public_subkeys[0].key)
            .unwrap();
        public.public_subkeys[0].signatures = vec![binding];
        gpg_fetch_with(&public, &secret.secret_subkeys[0].key).unwrap();
    }

    #[test]
    fn only_a_retryable_failure_is_tried_again() {
        let slept = std::cell::Cell::new(0);
        let sleep = |_| slept.set(slept.get() + 1);
        let mut n = 0;
        let r: Result<(), u32> = with_retries(&sleep, |e: &u32| *e == 1, || {
            n += 1;
            Err(2)
        });
        assert_eq!((r, n, slept.get()), (Err(2), 1, 0));
        let mut n = 0;
        let r: Result<(), u32> = with_retries(&sleep, |e: &u32| *e == 1, || {
            n += 1;
            Err(1)
        });
        assert_eq!((r, n, slept.get()), (Err(1), DEFAULT_FETCH_ATTEMPTS, DEFAULT_FETCH_ATTEMPTS - 1));
    }

    #[test]
    fn a_signature_may_run_a_day_ahead_of_the_clock_and_no_more() {
        let (secret, _) = make_test_key_with_subkey(true);
        let created = chrono::Utc::now();
        let t = created.timestamp();
        let sig = sig_config(pgp::packet::SignatureType::Binary, &secret, created, vec![])
            .sign(&secret, String::new, std::io::Cursor::new(b"x"))
            .unwrap();
        let skew = SIG_FUTURE_SKEW_SECS;
        check_signature_time(&sig, 0, t - skew, t).unwrap();
        let e = check_signature_time(&sig, 0, t - skew - 1, t).unwrap_err().to_string();
        assert!(e.contains("in the future"), "{e}");
    }

    /// Re-verifying an old release against a key snapshot that has
    /// expired since: valid when it signed, so valid at its signature time.
    #[test]
    fn at_signature_judges_expiry_when_the_release_was_signed() {
        use pgp::composed::ArmorOptions;
        use pgp::packet::SignatureType;
        let now = chrono::Utc::now();
        let (secret, public) = make_test_key_with_subkey(true);
        let body = b"old release\n";
        let day_ago = now - chrono::Duration::days(1);
        let sig = sig_at(&secret, body, day_ago, vec![]);
        let fetch_as = |key: &pgp::composed::SignedPublicKey, validity| {
            let ring = key.to_armored_string(ArmorOptions::default()).unwrap();
            gpg_fetch_files_at(ring.as_bytes(), false, body, sig.as_bytes(), validity)
        };

        // Created two days back, expired an hour ago; newer than the
        // self-signature make_test_key_with_subkey made just now.
        let lifetime = Some(chrono::Duration::days(2) - chrono::Duration::hours(1));
        let mut expired = public.clone();
        expired.details.users[0].signatures.push(user_id_sig(
            SignatureType::CertPositive,
            &secret,
            &public,
            now + chrono::Duration::seconds(5),
            lifetime,
        ));
        let err = fetch_as(&expired, KeyValidity::Now).unwrap_err();
        assert!(matches!(err, Error::GpgKeyExpired { .. }), "got {err:?}");
        let out = fetch_as(&expired, KeyValidity::AtSignature).unwrap();
        match out.verification {
            VerificationOutcome::Verified { sig_created, .. } => {
                let t = chrono::DateTime::parse_from_rfc3339(&sig_created.unwrap()).unwrap();
                assert_eq!(t.timestamp(), day_ago.timestamp());
            }
            other => panic!("expected Verified, got {other:?}"),
        }

        let mut revoked = public.clone();
        revoked.details.revocation_signatures.push(key_revocation(&secret, &public));
        let err = fetch_as(&revoked, KeyValidity::AtSignature).unwrap_err();
        assert!(matches!(err, Error::GpgKeyRevoked { .. }), "got {err:?}");

        let future = sig_at(&secret, body, now + chrono::Duration::days(2), vec![]);
        let ring = expired.to_armored_string(ArmorOptions::default()).unwrap();
        let err = gpg_fetch_files_at(ring.as_bytes(), false, body, future.as_bytes(), KeyValidity::AtSignature)
            .unwrap_err();
        assert!(matches!(err, Error::GpgSignatureInvalid { .. }), "got {err:?}");
    }

    #[test]
    fn at_signature_judges_subkey_expiry_when_the_release_was_signed() {
        use pgp::packet::SignatureType;
        let now = chrono::Utc::now();
        let (secret, mut public) = make_test_key_with_subkey(true);
        let lifetime = Some(chrono::Duration::days(2) - chrono::Duration::hours(1));
        let binding = subkey_sig(
            SignatureType::SubkeyBinding,
            &secret,
            &public.public_subkeys[0].key,
            now - chrono::Duration::days(2),
            lifetime,
        );
        public.public_subkeys[0].signatures = vec![binding];
        let at = |when: chrono::DateTime<chrono::Utc>| {
            check_subkey_validity(&public, &public.public_subkeys[0], when.timestamp())
        };
        assert!(matches!(at(now), Err(Error::GpgKeyExpired { .. })));
        at(now - chrono::Duration::days(1)).unwrap();
    }

    struct SigFile(Vec<Vec<u8>>);

    impl pgp::ser::Serialize for SigFile {
        fn to_writer<W: std::io::Write>(&self, w: &mut W) -> pgp::errors::Result<()> {
            self.0.iter().try_for_each(|p| Ok(w.write_all(p)?))
        }
    }

    fn sig_file(sigs: Vec<Vec<u8>>, armored: bool) -> Vec<u8> {
        let file = SigFile(sigs);
        if !armored {
            return file.0.concat();
        }
        let mut out = Vec::new();
        pgp::armor::write(&file, pgp::armor::BlockType::Signature, &mut out, None, true).unwrap();
        out
    }

    /// gnupg-2.4.7's .sig holds two signers; either one in the ring is enough.
    #[test]
    fn any_signature_in_a_multi_signature_file_can_verify() {
        use pgp::composed::ArmorOptions;
        let (secret, public) = make_test_key_with_subkey(true);
        let (outsider, _) = make_test_key_with_subkey(true);
        let (outsider2, _) = make_test_key_with_subkey(true);
        let keyring = public.to_armored_string(ArmorOptions::default()).unwrap();
        let body = b"two-signer release\n";
        let ours = binary_detached_sig(&secret.secret_subkeys[0].key, body);
        let theirs = binary_detached_sig(&outsider.secret_subkeys[0].key, body);
        let theirs2 = binary_detached_sig(&outsider2.secret_subkeys[0].key, body);
        for armored in [false, true] {
            for order in [
                vec![theirs.clone(), ours.clone()],
                vec![ours.clone(), theirs.clone()],
            ] {
                let sig = sig_file(order, armored);
                gpg_fetch_files(keyring.as_bytes(), false, body, &sig).unwrap();
            }
            let sig = sig_file(vec![theirs.clone(), theirs2.clone()], armored);
            let err = gpg_fetch_files(keyring.as_bytes(), false, body, &sig).unwrap_err();
            assert!(matches!(err, Error::GpgKeyMissing), "got {err:?}");
        }
    }

    /// The type and hash rules apply per signature, not to the file.
    #[test]
    fn a_refused_signature_does_not_veto_a_good_one() {
        use pgp::composed::{ArmorOptions, Deserializable, StandaloneSignature};
        use pgp::packet::SignatureType;
        use pgp::ser::Serialize;
        let (secret, public) = make_test_key_with_subkey(true);
        let keyring = public.to_armored_string(ArmorOptions::default()).unwrap();
        let body = b"release\n";
        let text = sign_detached_as(SignatureType::Text, &secret.secret_subkeys[0].key, body);
        let (text, _) = StandaloneSignature::from_armor_single(text.as_bytes()).unwrap();
        let good = binary_detached_sig(&secret.secret_subkeys[0].key, body);
        let sig = sig_file(vec![text.to_bytes().unwrap(), good], false);
        gpg_fetch_files(keyring.as_bytes(), false, body, &sig).unwrap();
    }

    #[test]
    fn a_sig_file_with_too_many_signatures_is_refused() {
        use pgp::composed::ArmorOptions;
        let (secret, public) = make_test_key_with_subkey(true);
        let keyring = public.to_armored_string(ArmorOptions::default()).unwrap();
        let body = b"release\n";
        let one = binary_detached_sig(&secret.secret_subkeys[0].key, body);
        for armored in [false, true] {
            let at_cap = sig_file(vec![one.clone(); MAX_SIGNATURES], armored);
            gpg_fetch_files(keyring.as_bytes(), false, body, &at_cap).unwrap();
            let over = sig_file(vec![one.clone(); MAX_SIGNATURES + 1], armored);
            match gpg_fetch_files(keyring.as_bytes(), false, body, &over) {
                Err(Error::GpgSignatureInvalid { reason }) => {
                    assert!(reason.contains("more than"), "{reason}")
                }
                other => panic!("expected GpgSignatureInvalid (armored {armored}), got {other:?}"),
            }
        }
    }

    /// RSA, because rpgp's EdDSA refuses the short digests by itself.
    #[test]
    fn weak_hash_signatures_are_refused() {
        use pgp::composed::{KeyType, SecretKeyParamsBuilder};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::packet::SignatureType;
        let mut rng = rand::thread_rng();
        let secret = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Rsa(2048))
            .can_sign(true)
            .primary_user_id("pkg-fetch rsa test <test@example.invalid>".into())
            .build()
            .unwrap()
            .generate(&mut rng)
            .unwrap()
            .sign(&mut rng, String::new)
            .unwrap();
        let public = signed_public(&secret);
        let body = b"rsa-signed release\n";
        for hash in [HashAlgorithm::MD5, HashAlgorithm::RIPEMD160] {
            let sig = sign_with_hash(SignatureType::Binary, hash, &secret, body);
            match gpg_fetch_raw(&public, body, &sig) {
                Err(Error::GpgSignatureInvalid { reason }) => {
                    assert!(reason.contains(&format!("weak hash algorithm {hash:?}")), "{reason}")
                }
                other => panic!("{hash:?}: expected GpgSignatureInvalid, got {other:?}"),
            }
        }
        for hash in [HashAlgorithm::SHA1, HashAlgorithm::SHA2_256, HashAlgorithm::SHA2_512] {
            let sig = sign_with_hash(SignatureType::Binary, hash, &secret, body);
            gpg_fetch_raw(&public, body, &sig).unwrap();
        }
    }

    /// A Text signature also verifies line-ending variants of the file.
    #[test]
    fn text_mode_signature_is_refused() {
        use pgp::packet::SignatureType;
        let (secret, public) = make_test_key_with_subkey(true);
        let body = b"release\r\n";
        let sig = sign_detached_as(SignatureType::Text, &secret.secret_subkeys[0].key, body);
        match gpg_fetch_raw(&public, body, &sig) {
            Err(Error::GpgSignatureInvalid { reason }) => {
                assert!(reason.contains("signature type"), "{reason}")
            }
            other => panic!("expected GpgSignatureInvalid, got {other:?}"),
        }
    }

    fn key_revocation(
        signer: &pgp::composed::SignedSecretKey,
        target: &pgp::composed::SignedPublicKey,
    ) -> pgp::packet::Signature {
        use pgp::packet::{SignatureType, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;
        let mut cfg = sig_config(SignatureType::KeyRevocation, signer, chrono::Utc::now(), vec![]);
        cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
            target.primary_key.key_id(),
        ))];
        cfg.sign_key(signer, String::new, &target.primary_key)
            .unwrap()
    }

    #[test]
    fn check_key_validity_rejects_revoked_key() {
        let (secret, mut public) = make_test_key_with_subkey(true);
        assert!(
            check_key_validity(&public, "fpr", unix_now()).is_ok(),
            "a fresh, unrevoked, non-expiring key must be valid"
        );
        public
            .details
            .revocation_signatures
            .push(key_revocation(&secret, &public));
        let err = check_key_validity(&public, "fpr", unix_now()).unwrap_err();
        assert!(matches!(err, Error::GpgKeyRevoked { .. }), "got {err:?}");
    }

    #[test]
    fn forged_key_revocation_is_ignored() {
        let (_, mut public) = make_test_key_with_subkey(true);
        let (other, _) = make_test_key_with_subkey(true);
        public
            .details
            .revocation_signatures
            .push(key_revocation(&other, &public));
        check_key_validity(&public, "fpr", unix_now()).unwrap();
    }

    /// Primary expiry comes from the newest self-certification that
    /// verifies; a forged newer one cannot change it.
    #[test]
    fn primary_expiry_reads_only_verified_self_signatures() {
        use pgp::packet::{SignatureType, SubpacketData};
        use pgp::types::Tag;
        let hour = chrono::Duration::hours(1);
        let (secret, public) = make_test_key_with_subkey(true);
        let (other, _) = make_test_key_with_subkey(true);
        let certify = |signer: &pgp::composed::SignedSecretKey, expiry: chrono::Duration| {
            let mut cfg = sig_config(
                SignatureType::CertPositive,
                signer,
                chrono::Utc::now() + chrono::Duration::seconds(5),
                vec![SubpacketData::KeyExpirationTime(expiry)],
            );
            cfg.unhashed_subpackets.clear();
            cfg.sign_certification(signer, String::new, Tag::UserId, &public.details.users[0].id)
                .unwrap()
        };

        let mut forged = public.clone();
        forged.details.users[0].signatures.push(certify(&other, hour));
        check_key_validity(&forged, "fpr", unix_now()).unwrap();

        let mut genuine = public.clone();
        genuine.details.users[0].signatures.push(certify(&secret, hour));
        let err = check_key_validity(&genuine, "fpr", unix_now()).unwrap_err();
        assert!(matches!(err, Error::GpgKeyExpired { .. }), "got {err:?}");

        // Created two days back, a three-day expiry still has a day left.
        let mut extended = public.clone();
        extended.details.users[0]
            .signatures
            .push(certify(&secret, chrono::Duration::days(3)));
        check_key_validity(&extended, "fpr", unix_now()).unwrap();

        let mut zero = public.clone();
        zero.details.users[0].signatures.push(certify(&secret, chrono::Duration::zero()));
        check_key_validity(&zero, "fpr", unix_now()).unwrap();
    }

    fn user_id_sig(
        typ: pgp::packet::SignatureType,
        signer: &pgp::composed::SignedSecretKey,
        key: &pgp::composed::SignedPublicKey,
        created: chrono::DateTime<chrono::Utc>,
        expiry: Option<chrono::Duration>,
    ) -> pgp::packet::Signature {
        use pgp::types::Tag;
        let extra = expiry.map(pgp::packet::SubpacketData::KeyExpirationTime).into_iter().collect();
        sig_config(typ, signer, created, extra)
            .sign_certification(signer, String::new, Tag::UserId, &key.details.users[0].id)
            .unwrap()
    }

    fn direct_key_sig(
        signer: &pgp::composed::SignedSecretKey,
        key: &pgp::composed::SignedPublicKey,
        created: chrono::DateTime<chrono::Utc>,
        expiry: Option<chrono::Duration>,
    ) -> pgp::packet::Signature {
        let extra = expiry.map(pgp::packet::SubpacketData::KeyExpirationTime).into_iter().collect();
        sig_config(pgp::packet::SignatureType::Key, signer, created, extra)
            .sign_key(signer, String::new, &key.primary_key)
            .unwrap()
    }

    /// rpgp counts a CertRevocation as a certification; it carries no
    /// expiry, so letting it be "newest" would revive an expired key.
    #[test]
    fn a_newer_user_id_revocation_does_not_clear_primary_expiry() {
        use pgp::packet::SignatureType;
        let now = chrono::Utc::now();
        let (secret, mut public) = make_test_key_with_subkey(true);
        let expired = user_id_sig(
            SignatureType::CertPositive,
            &secret,
            &public,
            now,
            Some(chrono::Duration::hours(1)),
        );
        let revoked = user_id_sig(
            SignatureType::CertRevocation,
            &secret,
            &public,
            now + chrono::Duration::seconds(5),
            None,
        );
        public.details.users[0].signatures.extend([expired, revoked]);
        let err = check_key_validity(&public, "fpr", unix_now()).unwrap_err();
        assert!(matches!(err, Error::GpgKeyExpired { .. }), "got {err:?}");
    }

    #[test]
    fn a_direct_key_signature_sets_and_clears_primary_expiry() {
        use pgp::packet::SignatureType;
        let now = chrono::Utc::now();
        let hour = Some(chrono::Duration::hours(1));
        let (secret, public) = make_test_key_with_subkey(true);
        let (other, _) = make_test_key_with_subkey(true);

        let mut set = public.clone();
        set.details.direct_signatures.push(direct_key_sig(&secret, &public, now, hour));
        let err = check_key_validity(&set, "fpr", unix_now()).unwrap_err();
        assert!(matches!(err, Error::GpgKeyExpired { .. }), "got {err:?}");

        let mut cleared = public.clone();
        let old = now - chrono::Duration::seconds(5);
        cleared.details.users[0]
            .signatures
            .push(user_id_sig(SignatureType::CertPositive, &secret, &public, old, hour));
        cleared.details.direct_signatures.push(direct_key_sig(&secret, &public, now, None));
        check_key_validity(&cleared, "fpr", unix_now()).unwrap();

        let mut forged = public.clone();
        forged.details.direct_signatures.push(direct_key_sig(&other, &public, now, hour));
        check_key_validity(&forged, "fpr", unix_now()).unwrap();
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
            allowed_hosts: None,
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
            allowed_hosts: None,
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
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::TooLarge { max_bytes: 8 }), "got {err:?}");
        assert!(!dest.exists());
    }

    #[test]
    fn split_url_filename_edges() {
        assert_eq!(split_url_filename("https://h/a/f.tgz#frag"), Some(("https://h/a", "f.tgz")));
        assert_eq!(split_url_filename("https://h/f.tgz?x=/y"), Some(("https://h", "f.tgz")));
        assert_eq!(split_url_filename("https://host"), None);
        assert_eq!(split_url_filename("https://host/dir/"), None);
        assert_eq!(split_url_filename("no-scheme/f.tgz"), None);
    }

    #[test]
    fn lookup_in_sha256sums_reads_bsd_tag_lines() {
        let body = "SHA256 (a.tgz) = 00000000000000000000000000000000000000000000000000000000000000AA\n\
                    SHA256 (b (1).tgz) = 00000000000000000000000000000000000000000000000000000000000000bb\n";
        assert!(lookup_in_sha256sums(body, "a.tgz").unwrap().ends_with("aa"));
        assert!(lookup_in_sha256sums(body, "b (1).tgz").unwrap().ends_with("bb"));
        assert_eq!(lookup_in_sha256sums("SHA256 (a.tgz) = nothex", "a.tgz"), None);
    }

    #[test]
    fn bare_sha256_wants_exactly_one_digest() {
        let hex = "ab".repeat(32);
        assert_eq!(bare_sha256(&format!("  {}\n", hex.to_uppercase())), Some(hex.clone()));
        assert_eq!(bare_sha256("<!DOCTYPE"), None);
        assert_eq!(bare_sha256(&"g".repeat(64)), None);
        assert_eq!(bare_sha256(&format!("{hex} {hex}")), None);
        assert_eq!(bare_sha256(""), None);
    }

    #[test]
    fn scheme_and_host_errors() {
        assert!(matches!(scheme_of("://h/f"), Err(Error::InvalidUrl(_, "empty scheme"))));
        assert!(matches!(scheme_of("h/f"), Err(Error::InvalidUrl(_, "missing scheme"))));
        assert!(matches!(url_host("unix:/run/x"), Err(Error::InvalidUrl(_, "empty host"))));
        assert!(matches!(url_host("http://"), Err(Error::InvalidUrl(_, "malformed URL"))));
    }

    proptest::proptest! {
        #[test]
        fn sha256sums_lookup_ignores_unrelated_lines(
            hex in "[0-9a-fA-F]{64}",
            noise in proptest::collection::vec("[ -~]{0,80}", 0..20),
            at in 0usize..20,
        ) {
            let lines: Vec<String> = noise.into_iter().filter(|l| !l.contains("f.tgz")).collect();
            let mut lines = lines;
            let at = at.min(lines.len());
            lines.insert(at, format!("{hex}  f.tgz"));
            let got = lookup_in_sha256sums(&lines.join("\n"), "f.tgz");
            proptest::prop_assert_eq!(got, Some(hex.to_ascii_lowercase()));
        }

        #[test]
        fn sha256sums_lookup_only_returns_digests(body in "[ -~\n]{0,400}") {
            if let Some(hex) = lookup_in_sha256sums(&body, "f.tgz") {
                proptest::prop_assert!(is_sha256_hex(&hex) && hex == hex.to_ascii_lowercase());
            }
        }

        #[test]
        fn url_host_never_trusts_userinfo(
            scheme in "https?",
            user in proptest::option::of("[a-z.]{1,12}(:[a-z0-9]{0,6})?"),
            host in "[a-z]{1,10}\\.example",
            port in proptest::option::of(1u16..),
            rest in "(/[a-z?#=@.]{0,10}){0,3}",
        ) {
            let userinfo = user.as_ref().map(|u| format!("{u}@")).unwrap_or_default();
            let port = port.map(|p| format!(":{p}")).unwrap_or_default();
            let url = format!("{scheme}://{userinfo}{host}{port}{rest}");
            match url_host(&url) {
                Ok(h) => {
                    proptest::prop_assert!(user.is_none(), "{url} passed with userinfo");
                    proptest::prop_assert_eq!(h, host);
                }
                Err(Error::InvalidUrl(_, reason)) => {
                    proptest::prop_assert!(user.is_some(), "{url}: {reason}");
                }
                Err(e) => proptest::prop_assert!(false, "{url}: {e:?}"),
            }
        }

        #[test]
        fn split_url_filename_takes_the_last_path_segment(
            dirs in "(/[a-z0-9._-]{1,8}){0,3}",
            name in "[a-z0-9._-]{1,12}",
            query in proptest::option::of("\\?[a-z=/#&]{0,12}"),
        ) {
            let url = format!("https://h.example{dirs}/{name}{}", query.unwrap_or_default());
            let (parent, file) = split_url_filename(&url).unwrap();
            proptest::prop_assert_eq!(parent, format!("https://h.example{dirs}"));
            proptest::prop_assert_eq!(file, name);
        }
    }

    #[test]
    fn split_url_filename_basic() {
        let (parent, name) = split_url_filename("https://example.com/dir/foo-1.0.tar.gz").unwrap();
        assert_eq!(parent, "https://example.com/dir");
        assert_eq!(name, "foo-1.0.tar.gz");
    }

    #[test]
    fn split_url_filename_drops_query() {
        let (parent, name) = split_url_filename("https://example.com/a/b?token=x").unwrap();
        assert_eq!(parent, "https://example.com/a");
        assert_eq!(name, "b");
    }

    #[test]
    fn lookup_in_sha256sums_finds_named_file() {
        let body = "aaaa...  first\n0000000000000000000000000000000000000000000000000000000000000001  second.bin\n";
        let hash = lookup_in_sha256sums(body, "second.bin").unwrap();
        assert_eq!(
            hash,
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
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
    fn lookup_in_sha256sums_skips_single_token_lines() {
        let body = "SHA256SUMS\n---\n0000000000000000000000000000000000000000000000000000000000000009\n0000000000000000000000000000000000000000000000000000000000000004  foo\n";
        let hash = lookup_in_sha256sums(body, "foo").unwrap();
        assert!(hash.ends_with("4"));
    }

    #[test]
    fn url_host_extracts_host_without_port() {
        assert_eq!(url_host("https://example.com/x").unwrap(), "example.com");
        assert_eq!(url_host("https://a.b.c:8080/x").unwrap(), "a.b.c");
    }

    #[test]
    fn url_host_refuses_userinfo() {
        for u in [
            "http://trusted.example:x@evil/",
            "http://trusted.example@evil/",
            "https://:pw@evil/",
        ] {
            match url_host(u) {
                Err(Error::InvalidUrl(_, reason)) => assert!(reason.contains("credentials")),
                other => panic!("{u}: expected InvalidUrl, got {other:?}"),
            }
        }
    }

    #[test]
    fn url_host_reads_the_host_ureq_dials() {
        assert_eq!(url_host("http://evil#@trusted.example/").unwrap(), "evil");
        assert_eq!(url_host("http://evil?@trusted.example/").unwrap(), "evil");
        assert_eq!(url_host("HTTPS://Example.COM/x").unwrap(), "example.com");
        assert_eq!(url_host("http://[::1]:8080/x").unwrap(), "::1");
        assert_eq!(url_host("http://127.0.0.2:9/x").unwrap(), "127.0.0.2");
        assert!(matches!(url_host("no-scheme"), Err(Error::InvalidUrl(..))));
    }

    #[test]
    fn host_allowed_ignores_case_and_ipv6_brackets() {
        let allowed = vec!["FTP.GNU.org".to_string(), "[::1]".to_string()];
        assert!(host_allowed("https://ftp.gnu.org/gnu/foo", &allowed).unwrap());
        assert!(host_allowed("http://[::1]/x", &allowed).unwrap());
        assert!(!host_allowed("http://trusted.example:x@evil/", &allowed).unwrap_or(false));
    }

    #[test]
    fn host_allowed_membership() {
        let allowed = vec!["ftp.gnu.org".to_string(), "github.com".to_string()];
        assert!(host_allowed("https://ftp.gnu.org/gnu/foo", &allowed).unwrap());
        assert!(!host_allowed("https://example.com/x", &allowed).unwrap());
    }

    #[test]
    fn default_max_bytes_is_four_gib() {
        // Pin the constant: every arithmetic mutation of the
        // 4*1024*1024*1024 expression still yields a value larger than
        // any test body, so no behavioural test catches them.
        assert_eq!(DEFAULT_MAX_BYTES, 4_294_967_296);
    }

    #[test]
    fn body_exactly_at_max_bytes_is_accepted() {
        // total == max_bytes must succeed; only total > max_bytes is an
        // error. Guards the `>` boundary against `>=`.
        let tmp = tempdir().unwrap();
        let body = b"12345678";
        let src = write_payload(tmp.path(), "src.bin", body);
        let dest = tmp.path().join("dest.bin");
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::None,
            destination: &dest,
            max_bytes: Some(body.len() as u64),
            allowed_hosts: None,
        };
        let r = fetch(&req).unwrap();
        assert_eq!(r.size, body.len() as u64);
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn known_sha256_rejects_64_char_non_hex() {
        // 64 chars long but not hex: the length clause passes, so only
        // the hex-digit clause rejects it. Guards `||` against `&&`.
        let tmp = tempdir().unwrap();
        let src = write_payload(tmp.path(), "src.bin", b"x");
        let dest = tmp.path().join("dest.bin");
        let bad = "z".repeat(64);
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::KnownSha256 { sha256: &bad },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::BadSha256Hex(_)), "got {err:?}");
    }

    /// Pins read_sidecar_file's NotFound guard: ENOTDIR fails the open
    /// itself and must not read as "absent".
    #[test]
    fn a_sidecar_that_cannot_be_opened_is_not_absent() {
        let tmp = tempdir().unwrap();
        let file = write_payload(tmp.path(), "src.bin", b"x");
        let under_a_file = file_url(&file.join("src.bin.sha256"));
        assert!(matches!(
            read_sidecar_file(&under_a_file),
            Err(Error::PathIo { what: "sidecar file", .. })
        ));
        let missing = file_url(&tmp.path().join("missing.sha256"));
        assert!(read_sidecar_file(&missing).unwrap().is_none());
    }

    #[test]
    fn a_payload_read_error_names_the_source_file() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("src.tar.gz");
        std::fs::create_dir(&dir).unwrap();
        let dest = tmp.path().join("dest.bin");
        let err = fetch(&FetchRequest {
            url: &file_url(&dir),
            verification: Verification::None,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        })
        .unwrap_err();
        match err {
            Error::PathIo { what: "source file", path, .. } => assert_eq!(path, dir),
            other => panic!("expected PathIo source file, got {other:?}"),
        }
        assert!(!dest.exists());
    }

    #[test]
    fn auto_sibling_sha256_as_directory_surfaces_io_error() {
        // A sibling `<url>.sha256` that is a directory opens but fails to
        // read; that must surface, not be swallowed as "absent".
        let tmp = tempdir().unwrap();
        let src = write_payload(tmp.path(), "src.bin", b"hello\n");
        std::fs::create_dir(tmp.path().join("src.bin.sha256")).unwrap();
        let dest = tmp.path().join("dest.bin");
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::Auto,
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::PathIo { what: "sidecar file", .. }), "got {err:?}");
        assert!(!dest.exists());
    }

    #[test]
    fn gpg_sig_url_as_directory_surfaces_io_error() {
        // A sig_url that is a directory opens but fails to read; that
        // must surface, not be reported as "signature URL not found".
        let tmp = tempdir().unwrap();
        let src = write_payload(tmp.path(), "src.bin", b"data\n");
        let (_signing, armored_pub) = make_test_key();
        let keyring = tmp.path().join("keyring.asc");
        std::fs::write(&keyring, armored_pub).unwrap();
        let sig_dir = tmp.path().join("src.bin.sig");
        std::fs::create_dir(&sig_dir).unwrap();
        let dest = tmp.path().join("dest.bin");
        let req = FetchRequest {
            url: &file_url(&src),
            verification: Verification::GpgSig {
                sig_url: &file_url(&sig_dir),
                keyring: &keyring,
                validity: KeyValidity::Now,
            },
            destination: &dest,
            max_bytes: None,
            allowed_hosts: None,
        };
        let err = fetch(&req).unwrap_err();
        assert!(matches!(err, Error::PathIo { what: "sidecar file", .. }), "got {err:?}");
    }
}
