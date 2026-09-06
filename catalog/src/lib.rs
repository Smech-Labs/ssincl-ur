#![forbid(unsafe_code)]

//! Catalog parser and validator for the Ur Project orchestrator.
//!
//! Loads a checked-out `ur-catalog` repo, verifies the detached
//! Ed25519 signature against a caller-supplied owner key, loads and
//! verifies TUF trust roots, cross-checks every reference declared in
//! `catalog.toml`, and emits a typed [`Catalog`] value.
//!
//! Pure parser/validator. No network I/O, no subprocess, no git
//! operations -- the caller (orchestrator binary, CLI) owns fetching
//! the repo to disk and points this crate at the resulting directory.
//!
//! See `docs/components/catalog.md` for the authoritative component
//! spec and `docs/design/catalog.md` for the catalog format.

mod decl;
mod error;
mod raw;
mod types;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub use decl::{
    Catalog, ImageRegistryDecl, RecipeRegistryDecl, ReleaseRepoDecl, SigningDecl,
    StageRepoDecl, TrustRoot,
};
pub use error::Error;
pub use types::{
    Arch, KeyFingerprint, RegistryName, RegistryShape, RepoName, RepoSnapshotRef, Stage,
};

const CATALOG_TOML: &str = "catalog.toml";
const CATALOG_SIG: &str = "catalog.toml.sig";

/// Load and fully validate a catalog from a local checkout.
///
/// Returns either a fully-validated [`Catalog`] or a typed [`Error`].
/// No partial-`Catalog` state is ever exposed: if any validation rule
/// fails, the error is returned and nothing in the returned value is
/// partially populated.
///
/// The caller is responsible for:
///
/// - fetching the catalog repo to `root` (e.g. `git clone`);
/// - supplying the `owner_key` it expects (compiled into the
///   orchestrator binary; flag-supplied for CLI dry-runs);
/// - supplying `expected_schema` so the parser refuses a catalog
///   whose schema doesn't match what this caller knows how to
///   consume.
///
/// This function performs no I/O beyond reading files under `root`.
pub fn load(
    root: &Path,
    owner_key: &pkg_sign::PublicKey,
    expected_schema: u32,
) -> Result<Catalog, Error> {
    let toml_path = root.join(CATALOG_TOML);
    let sig_path = root.join(CATALOG_SIG);

    let toml_bytes = fs::read(&toml_path)?;
    verify_signature(&sig_path, &toml_bytes, owner_key)?;

    let toml_str = std::str::from_utf8(&toml_bytes).map_err(|e| {
        Error::Toml(serde::de::Error::custom(format!(
            "catalog.toml is not valid UTF-8: {e}"
        )))
    })?;
    let raw: raw::RawCatalog = toml::from_str(toml_str)?;

    let mut trust_root_shas: BTreeMap<String, String> = BTreeMap::new();
    for (path, sha) in raw
        .stage_repos
        .iter()
        .map(|sr| (sr.tuf_root_path.clone(), sr.tuf_root_sha256.clone()))
        .chain(
            raw.release_repos
                .iter()
                .map(|rr| (rr.tuf_root_path.clone(), rr.tuf_root_sha256.clone())),
        )
    {
        match trust_root_shas.insert(path.clone(), sha.clone()) {
            None => {}
            Some(prev) if prev == sha => {}
            Some(prev) => {
                return Err(Error::DuplicateTrustRootPath {
                    path: PathBuf::from(path),
                    sha_a: prev,
                    sha_b: sha,
                });
            }
        }
    }

    let mut trust_roots = BTreeMap::new();
    for (path, expected_sha) in &trust_root_shas {
        let loaded = load_trust_root(root, path, expected_sha)?;
        trust_roots.insert(path.clone(), loaded);
    }

    raw::convert(raw, owner_key, expected_schema, trust_roots)
}

fn verify_signature(
    sig_path: &Path,
    toml_bytes: &[u8],
    owner_key: &pkg_sign::PublicKey,
) -> Result<(), Error> {
    let sig_text = match fs::read_to_string(sig_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::SignatureMissing),
        Err(e) => return Err(Error::Io(e)),
    };
    let trimmed = sig_text.trim();
    let sig = pkg_sign::Signature::from_hex(trimmed)
        .map_err(|e| Error::SignatureInvalid(format!("{e:?}")))?;
    pkg_sign::verify_bytes(owner_key, toml_bytes, &sig).map_err(|_| Error::SignatureUntrusted)?;
    Ok(())
}

// docs/design/catalog.md: tuf_root_path is "a path inside the catalog
// repo (under trust/)". Enforce that fail-closed before any join so a
// declared `../../etc/x` or `/etc/x` cannot escape `root` even when its
// sha happens to match.
fn validate_trust_root_path(declared: &str) -> Result<(), Error> {
    use std::path::Component;
    let mut comps = Path::new(declared).components();
    match comps.next() {
        Some(Component::Normal(c)) if c == "trust" => {}
        _ => return Err(Error::TrustRootOutsideTrustDir(declared.into())),
    }
    for c in comps {
        if !matches!(c, Component::Normal(_)) {
            return Err(Error::TrustRootOutsideTrustDir(declared.into()));
        }
    }
    Ok(())
}

fn load_trust_root(
    root: &Path,
    declared_path: &str,
    expected_sha: &str,
) -> Result<TrustRoot, Error> {
    validate_trust_root_path(declared_path)?;
    // The lexical check above constrains the declared string; fs::read
    // would then follow symlinks, so `trust/x.json` pointing out of the
    // tree still got read. Resolve the path and require it to land under
    // the real trust/ directory, then read the resolved path so nothing
    // is re-walked between the check and the use.
    let path = match fs::canonicalize(root.join(declared_path)) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::TrustRootMissing(declared_path.into()))
        }
        Err(e) => return Err(Error::Io(e)),
    };
    if !path.starts_with(fs::canonicalize(root)?.join("trust")) {
        return Err(Error::TrustRootOutsideTrustDir(declared_path.into()));
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::TrustRootMissing(declared_path.into()))
        }
        Err(e) => return Err(Error::Io(e)),
    };
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual_sha = hex::encode(hasher.finalize());
    if actual_sha != expected_sha.to_ascii_lowercase() {
        return Err(Error::TrustRootHashMismatch {
            path: declared_path.into(),
            expected: expected_sha.to_string(),
            found: actual_sha,
        });
    }
    // The sha256 pin is the catalog owner's signed statement about these
    // exact bytes, so it gates first and cheaply; TUF verification is a
    // second, independent guarantee about their *contents*, and neither
    // stands in for the other. `previous: None` because the catalog is
    // where the anchor is declared -- there is no prior root to rotate
    // from, which is the same call every other consumer makes on first
    // load.
    let root_json = pkg_tuf::verify_root(&bytes, None).map_err(|e| Error::TrustRootInvalid {
        path: declared_path.into(),
        reason: e.to_string(),
    })?;
    Ok(TrustRoot {
        path: declared_path.into(),
        sha256: actual_sha,
        root_json,
    })
}
