//! The on-disk form of a cached index: a small cache-only header wrapped
//! around [`pkg_format::index`], which is the same encoding a repo publishes.
//!
//! The manifest encoding itself lives in `pkg-format` because the publisher
//! and the client both need it and "almost the same codec in two crates" is
//! how a producer and a consumer drift apart. What is local to a cache -- the
//! key of the input the entry was built from, and a reuse token per manifest
//! so a rolled repo can keep what did not move -- lives here, because a
//! published artifact has no use for either.
//!
//! The stored frame, not the wire's zstd one: a warm command reads this on
//! every invocation, and trading 20-odd MiB of disk for skipping an inflate
//! is the right way round for a file that never leaves the machine.

use pkg_format::Manifest;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"PKGIDX\0\0";

/// Bump on any change to *this* header. The manifest encoding carries its own
/// version, and both are folded into the cache key, so a bump on either side
/// orphans old entries rather than misreading them.
pub const VERSION: u16 = 5;

/// Length of the trailing digest over the body.
const DIGEST: usize = 32;

/// One cached index.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// Hex digest of the exact input this was built from. Equal means the
    /// whole entry is still the right answer.
    pub exact: String,
    /// Per manifest, in order: an opaque string the producer compares to
    /// decide "this one has not changed". The remote path uses the sha256
    /// `targets.json` pins the pkg-meta at; the local path uses the source
    /// path with its length and mtime.
    pub tokens: Vec<String>,
    /// Keys the build could not read, in enumeration order. Kept so a hit can
    /// report them again: an entry that dropped them would quietly turn a
    /// broken manifest into a manifest nobody mentions.
    pub skipped: Vec<Skipped>,
    pub manifests: Vec<Manifest>,
}

/// A `pkgs/...` key the build could not read, and the manifest schema it is
/// in when that is why (a newer pkg reads it), else `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub key: String,
    pub schema: Option<u32>,
}

impl Skipped {
    pub fn unreadable(key: impl Into<String>) -> Self {
        Self { key: key.into(), schema: None }
    }
}

/// `tokens` must be one per manifest, in the same order.
pub fn encode<M: std::borrow::Borrow<Manifest>>(
    exact: &str,
    tokens: &[String],
    skipped: &[Skipped],
    manifests: &[M],
) -> Vec<u8> {
    debug_assert_eq!(
        tokens.len(),
        manifests.len(),
        "one reuse token per manifest"
    );
    let mut out = Vec::with_capacity(64 + tokens.len() * 80 + manifests.len() * 400);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    put_str(&mut out, exact);
    out.extend_from_slice(&(tokens.len() as u32).to_le_bytes());
    for t in tokens {
        put_str(&mut out, t);
    }
    out.extend_from_slice(&(skipped.len() as u32).to_le_bytes());
    for k in skipped {
        put_str(&mut out, &k.key);
        // A schema is >= 2, so 0 is free to mean "not a schema reason".
        out.extend_from_slice(&k.schema.unwrap_or(0).to_le_bytes());
    }
    out.extend_from_slice(&pkg_format::index::encode_uncompressed(manifests));
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out
}

/// `None` for anything this build cannot read back exactly: a body digest
/// that does not check out, wrong magic, wrong version, truncation, trailing
/// bytes, or a manifest blob the shared codec refuses.
pub fn decode(bytes: &[u8]) -> Option<Entry> {
    let body_len = bytes.len().checked_sub(DIGEST)?;
    let (body, want) = bytes.split_at(body_len);
    if Sha256::digest(body).as_slice() != want {
        return None;
    }
    let rest = body.strip_prefix(MAGIC.as_slice())?;
    let (version, rest) = rest.split_at_checked(2)?;
    if u16::from_le_bytes(version.try_into().ok()?) != VERSION {
        return None;
    }
    let (exact, rest) = take_str(rest)?;
    let (n, mut rest) = rest.split_at_checked(4)?;
    let n = u32::from_le_bytes(n.try_into().ok()?) as usize;
    // A count is a length prefix out of a file, so it is not trusted to size
    // an allocation; the loop grows to what is actually there.
    let mut tokens = Vec::new();
    for _ in 0..n {
        let (t, next) = take_str(rest)?;
        tokens.push(t);
        rest = next;
    }
    let (n, mut rest) = rest.split_at_checked(4)?;
    let n = u32::from_le_bytes(n.try_into().ok()?) as usize;
    let mut skipped = Vec::new();
    for _ in 0..n {
        let (key, next) = take_str(rest)?;
        let (schema, next) = next.split_at_checked(4)?;
        let schema = u32::from_le_bytes(schema.try_into().ok()?);
        skipped.push(Skipped { key, schema: (schema != 0).then_some(schema) });
        rest = next;
    }
    let manifests = pkg_format::index::decode(rest)?;
    // Defensive: `encode` will not produce a mismatch (it debug-asserts), and
    // reaching here needs a blob nothing in this crate writes. Cheap to check
    // and the alternative is a token list that silently addresses the wrong
    // manifest after a future header change.
    (tokens.len() == manifests.len()).then_some(Entry {
        exact,
        tokens,
        skipped,
        manifests,
    })
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn take_str(bytes: &[u8]) -> Option<(String, &[u8])> {
    let (n, rest) = bytes.split_at_checked(4)?;
    let n = u32::from_le_bytes(n.try_into().ok()?) as usize;
    let (s, rest) = rest.split_at_checked(n)?;
    Some((std::str::from_utf8(s).ok()?.to_string(), rest))
}
