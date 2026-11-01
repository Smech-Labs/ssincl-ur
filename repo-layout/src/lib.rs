#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// Input was not a 64-char lowercase-hex sha256 string.
    InvalidSha256(String),
    /// A pkgs/ path field that would leave its directory: `field` names
    /// which one (`name`, `subpkg`, `version`, `arch`).
    UnsafeComponent { field: &'static str, value: String },
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LayoutError::InvalidSha256(s) => {
                write!(f, "not a 64-char lowercase-hex sha256: {s:?}")
            }
            LayoutError::UnsafeComponent { field, value } => {
                write!(f, "unsafe {field} path component: {value:?}")
            }
        }
    }
}

impl std::error::Error for LayoutError {}

/// True iff `s` is exactly 64 lowercase hex chars -- the only
/// sha256 spelling the canonical layout accepts.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The single path-component traversal predicate for the
/// workspace (see `docs/design/foundations.md`). Rejects empty
/// components, separator bytes (`/`, `\`), and anything starting
/// with a dot (which covers `.`, `..`, and hidden files).
///
/// Domain-specific charsets (repo names, job ids, package names)
/// may layer stricter checks on top, but every path-building
/// writer routes through this rule at minimum.
pub fn is_safe_path_component(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('.') && !s.contains('/') && !s.contains('\\')
}

/// Compute `<root>/data/<sha[:2]>/<sha[2:4]>/<sha>`.
///
/// Validates the sha spelling and fails closed: a short,
/// mixed-case, or non-hex input is an error, never a malformed
/// path or a panic. Callers holding a raw digest use
/// [`data_path_for`] instead and skip the fallible spelling.
pub fn data_path(root: &Path, sha256: &str) -> Result<PathBuf, LayoutError> {
    store_path(root, "data", sha256)
}

/// Infallible [`data_path`] for callers that hold the raw 32-byte
/// digest: the hex spelling is produced here, so it is valid by
/// construction.
pub fn data_path_for(root: &Path, digest: &[u8; 32]) -> PathBuf {
    sharded_path(root, "data", &hex_lower(digest))
}

fn store_path(root: &Path, dir: &str, sha256: &str) -> Result<PathBuf, LayoutError> {
    if !is_valid_sha256_hex(sha256) {
        return Err(LayoutError::InvalidSha256(sha256.to_string()));
    }
    Ok(sharded_path(root, dir, sha256))
}

fn sharded_path(root: &Path, dir: &str, sha256: &str) -> PathBuf {
    root.join(dir).join(&sha256[..2]).join(&sha256[2..4]).join(sha256)
}

fn store_key(dir: &str, sha256: &str) -> Result<String, LayoutError> {
    if !is_valid_sha256_hex(sha256) {
        return Err(LayoutError::InvalidSha256(sha256.to_string()));
    }
    Ok(sharded_key(dir, sha256))
}

fn sharded_key(dir: &str, sha256: &str) -> String {
    format!("{dir}/{}/{}/{sha256}", &sha256[..2], &sha256[2..4])
}

fn hex_lower(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute `<root>/provenance/<sha[:2]>/<sha[2:4]>/<sha>` -- the
/// content-addressed buildroot-attestation record blob (see
/// `docs/design/buildroot-attestation.md`). A sibling of the `data/`
/// payload store in a separate namespace: payloads refcount against
/// manifest file lists, records against stubs, so the two stores keep
/// distinct GC semantics. Validates the sha spelling and fails closed,
/// exactly like [`data_path`]; raw-digest callers use
/// [`provenance_path_for`].
pub fn provenance_path(root: &Path, sha256: &str) -> Result<PathBuf, LayoutError> {
    store_path(root, "provenance", sha256)
}

/// Infallible [`provenance_path`] from a raw 32-byte digest: the hex
/// spelling is produced here, so it is valid by construction.
pub fn provenance_path_for(root: &Path, digest: &[u8; 32]) -> PathBuf {
    sharded_path(root, "provenance", &hex_lower(digest))
}

/// Compute `<root>/license-refs/<sha[:2]>/<sha[2:4]>/<sha>` -- a
/// content-addressed operator SPDX reference text cited by a schema-2
/// buildroot record's `[[license_ref]]` (see
/// `docs/design/buildroot-attestation.md`). A third sibling of `data/` and
/// `provenance/`: these are shared build inputs (many records cite the same
/// handful of texts, deduped by content across the repo), not installable
/// payloads and not per-build records, so they keep their own namespace and
/// GC roots. Validates the sha spelling and fails closed, like [`data_path`].
pub fn license_ref_path(root: &Path, sha256: &str) -> Result<PathBuf, LayoutError> {
    store_path(root, "license-refs", sha256)
}

/// Infallible [`license_ref_path`] from a raw 32-byte digest.
pub fn license_ref_path_for(root: &Path, digest: &[u8; 32]) -> PathBuf {
    sharded_path(root, "license-refs", &hex_lower(digest))
}

/// Compute `<root>/sources/<sha[:2]>/<sha[2:4]>/<sha>` -- a content-addressed
/// upstream source-archive blob, the exact tarball a build consumed (see
/// `docs/design/repo.md` "Sources tree"). A fourth sibling of `data/`,
/// `provenance/`, and `license-refs/`: sources are neither installable
/// payloads nor per-build records, they carry the source a package was built
/// from (offline repro, GPL corresponding-source), so they keep their own
/// namespace and GC roots (the provenance records' declared source shas).
/// The blob's sha256 is its content address AND its integrity check, the same
/// sha the recipe `[[source]]` and the signed provenance record pin. Validates
/// the sha spelling and fails closed, exactly like [`data_path`].
pub fn sources_path(root: &Path, sha256: &str) -> Result<PathBuf, LayoutError> {
    store_path(root, "sources", sha256)
}

/// Infallible [`sources_path`] from a raw 32-byte digest.
pub fn sources_path_for(root: &Path, digest: &[u8; 32]) -> PathBuf {
    sharded_path(root, "sources", &hex_lower(digest))
}

/// Compute `<root>/recipes/<sha[:2]>/<sha[2:4]>/<sha>` -- a content-addressed
/// recipe bundle: the deterministic tar of the recipe tree (`recipe.toml`,
/// `patches/`, `overrides.lua`, in-tree sources) a build ran, pinned by a
/// schema-5 provenance record's `recipe_bundle_sha256` (see
/// `docs/design/buildroot-attestation.md` "Recipe bundle"). A fifth sibling of
/// `data/`, `provenance/`, `license-refs/`, and `sources/`: the recipe is a
/// build input like the source archives, so it keeps its own namespace and GC
/// roots (the records' declared bundle shas). The blob's sha256 is its content
/// address AND integrity check. Validates the sha spelling and fails closed,
/// exactly like [`data_path`].
pub fn recipes_path(root: &Path, sha256: &str) -> Result<PathBuf, LayoutError> {
    store_path(root, "recipes", sha256)
}

/// Infallible [`recipes_path`] from a raw 32-byte digest.
pub fn recipes_path_for(root: &Path, digest: &[u8; 32]) -> PathBuf {
    sharded_path(root, "recipes", &hex_lower(digest))
}

/// Compute `<root>/policies/<sha[:2]>/<sha[2:4]>/<sha>` -- the content-addressed
/// `probes.toml` build-flag policy a build ran under, pinned by a schema-6
/// provenance record's `probe_policy_sha256` (see
/// `docs/design/buildroot-attestation.md` "Builder identity"). A sixth sibling
/// of `data/`, `provenance/`, `license-refs/`, `sources/`, and `recipes/`.
///
/// The policy earns its own store for the reason the recipe bundle did: it is a
/// build input that is NOT in version control (it is per-distro by design, see
/// `docs/design/probe-config.md`), so a bare hash in the record would be a
/// dangling reference -- a consumer could prove their policy differs and never
/// discover how. Storing the text makes `probe_policy_sha256` resolvable.
/// Only a policy loaded from a file is stored; a build on the compiled-in
/// default records no sha, because that text IS in version control.
/// Validates the sha spelling and fails closed, exactly like [`data_path`].
pub fn policies_path(root: &Path, sha256: &str) -> Result<PathBuf, LayoutError> {
    store_path(root, "policies", sha256)
}

/// Infallible [`policies_path`] from a raw 32-byte digest.
pub fn policies_path_for(root: &Path, digest: &[u8; 32]) -> PathBuf {
    sharded_path(root, "policies", &hex_lower(digest))
}

/// The URL-path form for a policy blob: `policies/<sha[:2]>/<sha[2:4]>/<sha>`.
/// Mirrors [`recipes_target_key`] so a remote client fetches the flag contract
/// by the same content-addressed shard the local store uses.
pub fn policies_target_key(sha256: &str) -> Result<String, LayoutError> {
    store_key("policies", sha256)
}

/// The URL-path form for a recipe bundle: `recipes/<sha[:2]>/<sha[2:4]>/<sha>`.
/// Mirrors [`sources_target_key`] so a remote client fetches a bundle by the
/// same content-addressed shard the local store uses.
pub fn recipes_target_key(sha256: &str) -> Result<String, LayoutError> {
    store_key("recipes", sha256)
}

/// The URL-path form for a provenance record blob:
/// `provenance/<sha[:2]>/<sha[2:4]>/<sha>`. The record is content-addressed and
/// self-verifying (its sha is both address and integrity check), so a remote
/// client fetches it by the same shard as the local store -- exactly like
/// [`sources_target_key`] and [`recipes_target_key`]. The record is NOT a TUF
/// target; trust flows through its own signature.
pub fn provenance_target_key(sha256: &str) -> Result<String, LayoutError> {
    store_key("provenance", sha256)
}

/// Compute `<root>/pkgs/<name>/<encoded subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
///
/// Independent of any specific `ArtifactRef` shape -- callers
/// pass the five components the path needs. Stays agnostic of
/// who owns the `ArtifactRef` type (dispatcher's
/// `autobuilder_api::ArtifactRef`, pkg-format's manifest header,
/// pkg-resolve's `PackageId`+version).
///
/// `subpkg` is the *logical* name (e.g. `lang/en@boldquot`); the
/// path component on disk is the [`encode_subpkg_path`] form
/// (`lang/en\x40boldquot`). Callers that walk the directory tree
/// to reconstruct a logical subpkg name run their findings back
/// through [`decode_subpkg_path`].
///
/// Fails closed with [`LayoutError::UnsafeComponent`] when name, version
/// or arch is not an [`is_safe_path_component`], or a `/`-separated subpkg
/// segment is empty or begins with `.`.
pub fn pkgs_path(
    root: &Path,
    name: &str,
    subpkg: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Result<PathBuf, LayoutError> {
    check_component("arch", arch)?;
    Ok(pkgs_version_dir(root, name, subpkg, version, release)?
        .join(arch)
        .join("pkg-meta"))
}

/// Compute `<root>/pkgs/<name>/<encoded subpkg>/<ver>/<rel>`, the
/// directory holding one arch dir per built arch. Refuses the same
/// unsafe fields as [`pkgs_path`].
pub fn pkgs_version_dir(
    root: &Path,
    name: &str,
    subpkg: &str,
    version: &str,
    release: u64,
) -> Result<PathBuf, LayoutError> {
    check_component("name", name)?;
    check_component("version", version)?;
    let subpkg = encode_checked_subpkg(subpkg)?;
    Ok(root
        .join("pkgs")
        .join(name)
        .join(subpkg)
        .join(version)
        .join(release.to_string()))
}

fn check_component(field: &'static str, value: &str) -> Result<(), LayoutError> {
    if is_safe_path_component(value) {
        Ok(())
    } else {
        Err(LayoutError::UnsafeComponent {
            field,
            value: value.to_string(),
        })
    }
}

fn encode_checked_subpkg(subpkg: &str) -> Result<String, LayoutError> {
    if subpkg.split('/').any(|seg| seg.is_empty() || seg.starts_with('.')) {
        return Err(LayoutError::UnsafeComponent {
            field: "subpkg",
            value: subpkg.to_string(),
        });
    }
    Ok(encode_subpkg_path(subpkg))
}

/// Compute the buildroot-attestation stub path beside a target's
/// pkg-meta: `<root>/pkgs/<name>/<encoded subpkg>/<ver>/<rel>/<arch>/provenance.toml`.
///
/// The stub is a tiny unsigned pointer at the content-addressed record
/// blob ([`provenance_path`]); it shares the pkg-meta's directory so it
/// inherits the package's lifetime and is discoverable from the target
/// with no index. Derived from [`pkgs_path`] so the subpkg encoding and
/// directory shape can never drift from the manifest's.
pub fn provenance_stub_path(
    root: &Path,
    name: &str,
    subpkg: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Result<PathBuf, LayoutError> {
    Ok(pkgs_path(root, name, subpkg, version, release, arch)?.with_file_name("provenance.toml"))
}

/// Compute the URL-path / `targets.json`-key form of the same
/// pkg-meta. Forward slashes; no leading slash; suitable both for
/// HTTP fetch URLs (after a `<base>/` prefix) and for the key
/// space of TUF `targets.json`.
///
/// The shape is identical to [`pkgs_path`] minus the root prefix,
/// rendered with forward slashes regardless of host platform, and
/// it refuses the same unsafe fields.
pub fn pkgs_target_key(
    name: &str,
    subpkg: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Result<String, LayoutError> {
    check_component("name", name)?;
    check_component("version", version)?;
    check_component("arch", arch)?;
    let subpkg = encode_checked_subpkg(subpkg)?;
    Ok(format!(
        "pkgs/{name}/{subpkg}/{version}/{release}/{arch}/pkg-meta"
    ))
}

/// TUF target `custom` object keys for a `pkgs/...` target: the
/// payload sizes denormalized out of the pkg-meta at publish, so a
/// catalog view can render bytes without parsing every pkg-meta.
/// `payload_size` is the compressed `.pkg-data` blob; `uncompressed_size`
/// is the sum of the manifest's regular-file sizes. The publisher
/// (repo-server) writes these; readers (dispatch-web) consume them and
/// fall back to a pkg-meta parse when absent (targets published before
/// the denormalization landed). Canonical contract -- both sides key off
/// these constants so the field names never drift.
pub const TARGET_CUSTOM_PAYLOAD_SIZE: &str = "payload_size";
pub const TARGET_CUSTOM_UNCOMPRESSED_SIZE: &str = "uncompressed_size";

/// An `archive.json` target whose `custom` carries this key (an RFC 3339
/// UTC time) is evicted: its pkg-meta stays, its payload is gone on purpose.
/// See docs/design/repo.md "Retention: payload eviction".
pub const TARGET_CUSTOM_EVICTED: &str = "evicted";

/// Parsed components of a [`pkgs_target_key`] / [`pkgs_path`] leaf.
/// `subpkg` is the *logical* name (already run back through
/// [`decode_subpkg_path`]); the other fields are verbatim path
/// segments (release stays a string -- callers that need a number
/// parse it themselves, matching the historical view parsers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgsTarget {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: String,
    pub arch: String,
}

/// Inverse of [`pkgs_target_key`]: parse a forward-slash
/// `pkgs/<name>/<sub...>/<version>/<release>/<arch>/pkg-meta` key back
/// into its components, decoding the subpkg to its logical form. The
/// subpkg is variable-length (a namespaced subpkg such as `lang/en`
/// contributes an extra component), so the three trailing positional
/// segments (version / release / arch) are anchored from the
/// `pkg-meta` leaf and everything between `<name>` and them is the
/// subpkg. Returns `None` for any other shape, an empty positional
/// segment, or a subpkg that fails [`decode_subpkg_path`].
pub fn parse_pkgs_target_key(key: &str) -> Option<PkgsTarget> {
    let segs: Vec<&str> = key.split('/').collect();
    if segs.first().copied()? != "pkgs" {
        return None;
    }
    if segs.last().copied()? != "pkg-meta" {
        return None;
    }
    // pkgs / name / sub / version / release / arch / pkg-meta = 7 min.
    if segs.len() < 7 {
        return None;
    }
    let arch = segs[segs.len() - 2];
    let release = segs[segs.len() - 3];
    let version = segs[segs.len() - 4];
    let name = segs[1];
    let sub_segs = &segs[2..segs.len() - 4];
    let subpkg = decode_subpkg_path(&sub_segs.join("/")).ok()?;
    if [name, version, release, arch].iter().any(|s| s.is_empty()) {
        return None;
    }
    Some(PkgsTarget {
        name: name.to_string(),
        subpkg,
        version: version.to_string(),
        release: release.to_string(),
        arch: arch.to_string(),
    })
}

/// Path-safe encoding of a subpkg name's `/`-separated components.
///
/// The logical subpkg name carries POSIX locale chars (`@`, `.`) and,
/// in principle, any reasonable byte; the on-disk layout requires
/// path-component safety. Each `/`-separated component is encoded
/// byte-by-byte:
///
/// - bytes in `[A-Za-z0-9._-]` pass through unchanged,
/// - every other byte becomes `\xNN` (lowercase hex of the byte).
///
/// `/` is preserved as the path separator so the namespace
/// structure of the name (e.g. `lang/<locale>`) shows up as
/// nested directories on disk. Backslash itself escapes to `\x5c`,
/// so the escape sequence is unambiguously decodable.
///
/// Identity on names that are already in the safe set -- which is
/// most of them (`main`, `libs`, `devel`, `lang/en`, ...). Only
/// names with `@`, `+`, codeset dots in unsafe positions, etc.
/// get escaped.
///
/// An encoder only: it passes `..` and empty segments through, so path
/// builders go through [`pkgs_path`] / [`pkgs_version_dir`], which refuse them.
pub fn encode_subpkg_path(name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        if b == b'/' {
            out.push('/');
        } else if is_safe_subpkg_byte(b) {
            out.push(b as char);
        } else {
            out.push('\\');
            out.push('x');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Percent-encode a target key, or any `/`-separated repo path, for an HTTP
/// URL: every byte outside RFC 3986 unreserved and `/`. The literal backslash
/// of an [`encode_subpkg_path`] escape (`lang/be\x40latin`) becomes `%5C`; a
/// WHATWG URL parser, the one behind `ureq`, would otherwise read it as `/`.
pub fn url_path(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(key.len());
    for &b in key.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => out.push(b as char),
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

/// Reverse of [`encode_subpkg_path`]. Rejects malformed escapes,
/// escapes the encoder never emits (a safe byte, `/`, or NUL), unescaped
/// unsafe bytes, decoded output that isn't valid UTF-8, and any empty,
/// `.` or `..` path component, so each logical name has exactly one
/// accepted on-disk spelling.
pub fn decode_subpkg_path(s: &str) -> Result<String, String> {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        let i = s.len() - rest.len();
        rest = tail;
        match b {
            b'\\' => {
                let [b'x', h, l, ..] = *rest else {
                    return Err(format!("malformed escape near byte {i}"));
                };
                let hi = decode_hex_digit(h)
                    .ok_or_else(|| format!("invalid hex digit at byte {}", i + 2))?;
                let lo = decode_hex_digit(l)
                    .ok_or_else(|| format!("invalid hex digit at byte {}", i + 3))?;
                let byte = (hi << 4) | lo;
                if byte == 0 || byte == b'/' || is_safe_subpkg_byte(byte) {
                    return Err(format!("non-canonical escape of 0x{byte:02x} at byte {i}"));
                }
                out.push(byte);
                rest = &rest[3..];
            }
            b'/' => out.push(b),
            _ if is_safe_subpkg_byte(b) => out.push(b),
            _ => {
                return Err(format!("unescaped byte 0x{b:02x} at {i}"));
            }
        }
    }
    let decoded = String::from_utf8(out)
        .map_err(|e| format!("decoded bytes are not valid UTF-8: {e}"))?;
    for component in decoded.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!("disallowed path component {component:?}"));
        }
    }
    Ok(decoded)
}

fn is_safe_subpkg_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

fn decode_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Compute the URL-path form of [`data_path`]. Same shape; useful
/// for HTTP URL builders that need a relative key under a base
/// URL. Validates like [`data_path`]; raw-digest callers use
/// [`data_target_key_for`].
pub fn data_target_key(sha256: &str) -> Result<String, LayoutError> {
    store_key("data", sha256)
}

/// Infallible [`data_target_key`] from a raw 32-byte digest.
pub fn data_target_key_for(digest: &[u8; 32]) -> String {
    sharded_key("data", &hex_lower(digest))
}

/// Compute the URL-path form of [`sources_path`]: `sources/<sha[:2]>/<sha[2:4]>/<sha>`.
/// The relative key a fetcher joins under a repo base URL to pull a source
/// blob. Validates like [`sources_path`]; raw-digest callers use
/// [`sources_target_key_for`].
pub fn sources_target_key(sha256: &str) -> Result<String, LayoutError> {
    store_key("sources", sha256)
}

/// Infallible [`sources_target_key`] from a raw 32-byte digest.
pub fn sources_target_key_for(digest: &[u8; 32]) -> String {
    sharded_key("sources", &hex_lower(digest))
}

/// `<path>.tmp` sibling for staged writes. Bare-name appends
/// rather than `with_extension` so a path like
/// `metadata/timestamp.json` lands at `timestamp.json.tmp`, not
/// `timestamp.tmp`.
pub fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Atomic write of `bytes` to `path`:
///
/// 1. Ensure `path.parent()` exists (`create_dir_all`).
/// 2. Write to a fresh `<path>.tmp.<pid>.<n>` (`O_EXCL`), `fsync` it.
/// 3. `rename(2)` the tmp file onto `path`. The rename is the
///    visibility commit point; readers either see the prior
///    bytes or the new bytes, never half-written state.
///
/// The pid and per-call counter keep concurrent writers to the same
/// `path`, in one process or several, off each other's tmp file.
///
/// On any failure mid-write, the tmp file is removed and the
/// original `path` is left untouched.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    atomic_write_streamed(path, |f| f.write_all(bytes))
}

/// [`atomic_write`] for callers that stream their bytes (large
/// blob downloads, encoders) instead of holding them in memory.
/// The closure writes into the tmp file; fsync, rename, and the
/// parent-dir fsync happen here. On closure or IO failure the tmp
/// file is removed and `path` is left untouched.
pub fn atomic_write_streamed(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path has no parent: {}", path.display()),
        )
    })?;
    std::fs::create_dir_all(parent)?;
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let write_result = (|| -> std::io::Result<()> {
        write(&mut f)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        // Durability of the rename itself: fsync the directory so
        // the new entry survives a crash, matching the strictest
        // hand-rolled writer this helper replaces (pkg-state).
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

/// Render `full` relative to `root` for use in human-readable
/// error messages. Falls back to the absolute path when `full` is
/// not under `root` (which is itself a sign of a caller bug).
pub fn relative_to_root(root: &Path, full: &Path) -> String {
    full.strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| full.display().to_string())
}

/// Recursively walk `root`, yielding every file named `pkg-meta` as an
/// absolute path. This is the one place that knows pkg-meta files live
/// scattered through the `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/` tree;
/// callers feed each path through their own extraction (parse the manifest,
/// stat for a cache key, decode the N-V-R) without re-rolling the walk.
///
/// Yields `io::Result` so callers pick their own error policy: a writer that
/// must not silently drop a package does `.collect::<io::Result<Vec<_>>>()?`;
/// a read-mostly view does `.filter_map(Result::ok)`. An unreadable
/// directory surfaces as one `Err` and the walk continues past it.
/// Ordering is unspecified (filesystem readdir order) -- sort downstream if
/// determinism is needed.
pub fn pkg_meta_paths(root: &Path) -> PkgMetaPaths {
    PkgMetaPaths {
        dirs: vec![root.to_path_buf()],
        pending: VecDeque::new(),
    }
}

pub struct PkgMetaPaths {
    dirs: Vec<PathBuf>,
    pending: VecDeque<std::io::Result<PathBuf>>,
}

impl Iterator for PkgMetaPaths {
    type Item = std::io::Result<PathBuf>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
            let dir = self.dirs.pop()?;
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) => return Some(Err(e)),
            };
            for entry in rd {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        self.pending.push_back(Err(e));
                        continue;
                    }
                };
                let path = entry.path();
                let ft = match entry.file_type() {
                    Ok(ft) => ft,
                    Err(e) => {
                        self.pending.push_back(Err(e));
                        continue;
                    }
                };
                if ft.is_dir() {
                    self.dirs.push(path);
                } else if path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {
                    self.pending.push_back(Ok(path));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SHA: &str = "0011223344556677889900112233445566778899001122334455667788990011";
    const LETTER_SHA: &str =
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

    #[test]
    fn url_path_encodes_a_subpkg_escape_and_keeps_the_slashes() {
        assert_eq!(url_path("pkgs/bash/bin/5.2/1/x86_64/pkg-meta"), "pkgs/bash/bin/5.2/1/x86_64/pkg-meta");
        let key = pkgs_target_key("acl", "lang/en@boldquot", "2.4.0", 3, "noarch").unwrap();
        assert_eq!(url_path(&key), "pkgs/acl/lang/en%5Cx40boldquot/2.4.0/3/noarch/pkg-meta");
        assert_eq!(url_path("a b+c"), "a%20b%2Bc");
    }

    #[test]
    fn layout_error_displays_the_bad_input() {
        let e = LayoutError::InvalidSha256("nope".into());
        let s = e.to_string();
        assert!(s.contains("not a 64-char lowercase-hex sha256"), "{s}");
        assert!(s.contains("nope"), "{s}");
    }

    #[test]
    fn data_path_uses_two_level_shard_prefix() {
        let p = data_path(Path::new("/srv/repo"), SHA).unwrap();
        assert_eq!(
            p,
            PathBuf::from(format!("/srv/repo/data/00/11/{}", SHA))
        );
    }

    #[test]
    fn data_target_key_matches_data_path_minus_root() {
        let key = data_target_key(SHA).unwrap();
        let path = data_path(Path::new("/srv/repo"), SHA).unwrap();
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn data_path_rejects_malformed_sha_fail_closed() {
        for bad in ["", "00", "zz", &SHA[..63], &format!("{}A", &SHA[..63])] {
            assert_eq!(
                data_path(Path::new("/srv/repo"), bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
            assert!(data_target_key(bad).is_err());
        }
        // SHA is digits-only, so uppercase it via a letterful sha.
        let upper = LETTER_SHA.to_uppercase();
        assert!(data_path(Path::new("/srv/repo"), &upper).is_err());
    }

    #[test]
    fn provenance_path_uses_two_level_shard_prefix() {
        let p = provenance_path(Path::new("/srv/repo"), SHA).unwrap();
        assert_eq!(
            p,
            PathBuf::from(format!("/srv/repo/provenance/00/11/{}", SHA))
        );
    }

    #[test]
    fn provenance_path_rejects_malformed_sha_fail_closed() {
        for bad in ["", "00", "zz", &SHA[..63], &format!("{}A", &SHA[..63])] {
            assert_eq!(
                provenance_path(Path::new("/srv/repo"), bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
        }
        assert!(provenance_path(Path::new("/srv/repo"), &LETTER_SHA.to_uppercase()).is_err());
    }

    #[test]
    fn provenance_path_for_matches_string_form() {
        let mut digest = [0u8; 32];
        for (i, chunk) in SHA.as_bytes().chunks(2).enumerate() {
            digest[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        assert_eq!(
            provenance_path_for(Path::new("/srv/repo"), &digest),
            provenance_path(Path::new("/srv/repo"), SHA).unwrap()
        );
    }

    #[test]
    fn provenance_target_key_matches_provenance_path_minus_root() {
        let key = provenance_target_key(SHA).unwrap();
        assert_eq!(key, format!("provenance/00/11/{SHA}"));
        let path = provenance_path(Path::new("/srv/repo"), SHA).unwrap();
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn provenance_and_policies_target_keys_reject_malformed_sha() {
        for bad in ["", "00", "zz", &SHA[..63], &format!("{}A", &SHA[..63]), &LETTER_SHA.to_uppercase()] {
            assert_eq!(
                provenance_target_key(bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
            assert_eq!(
                policies_target_key(bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn policies_target_key_shape() {
        assert_eq!(
            policies_target_key(LETTER_SHA).unwrap(),
            format!("policies/aa/bb/{LETTER_SHA}")
        );
    }

    #[test]
    fn provenance_path_is_a_sibling_of_data_not_under_it() {
        // Separate namespace: the record store must not land inside the
        // payload store (distinct refcount/GC).
        let prov = provenance_path(Path::new("/srv/repo"), SHA).unwrap();
        assert!(prov.starts_with("/srv/repo/provenance"));
        assert!(!prov.starts_with("/srv/repo/data"));
    }

    #[test]
    fn license_ref_path_shards_and_is_a_third_sibling() {
        let lr = license_ref_path(Path::new("/srv/repo"), SHA).unwrap();
        assert_eq!(
            lr,
            PathBuf::from(format!("/srv/repo/license-refs/00/11/{}", SHA))
        );
        assert!(!lr.starts_with("/srv/repo/data"));
        assert!(!lr.starts_with("/srv/repo/provenance"));
    }

    #[test]
    fn license_ref_path_rejects_malformed_sha_fail_closed() {
        for bad in ["", "00", "zz", &SHA[..63]] {
            assert_eq!(
                license_ref_path(Path::new("/srv/repo"), bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn license_ref_path_for_matches_string_form() {
        let mut digest = [0u8; 32];
        for (i, chunk) in SHA.as_bytes().chunks(2).enumerate() {
            digest[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        assert_eq!(
            license_ref_path_for(Path::new("/srv/repo"), &digest),
            license_ref_path(Path::new("/srv/repo"), SHA).unwrap()
        );
    }

    #[test]
    fn sources_path_shards_and_is_a_fourth_sibling() {
        let sp = sources_path(Path::new("/srv/repo"), SHA).unwrap();
        assert_eq!(
            sp,
            PathBuf::from(format!("/srv/repo/sources/00/11/{}", SHA))
        );
        assert!(!sp.starts_with("/srv/repo/data"));
        assert!(!sp.starts_with("/srv/repo/provenance"));
        assert!(!sp.starts_with("/srv/repo/license-refs"));
    }

    #[test]
    fn sources_target_key_matches_sources_path_minus_root() {
        let key = sources_target_key(SHA).unwrap();
        let path = sources_path(Path::new("/srv/repo"), SHA).unwrap();
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn recipes_path_is_a_fifth_content_addressed_sibling() {
        let rp = recipes_path(Path::new("/srv/repo"), SHA).unwrap();
        assert_eq!(
            rp,
            Path::new("/srv/repo/recipes").join(&SHA[..2]).join(&SHA[2..4]).join(SHA)
        );
        // Distinct namespace from the other four siblings.
        for other in ["data", "provenance", "license-refs", "sources"] {
            assert!(!rp.starts_with(format!("/srv/repo/{other}")));
        }
    }

    #[test]
    fn policies_target_key_matches_policies_path_minus_root() {
        let key = policies_target_key(SHA).unwrap();
        let path = policies_path(Path::new("/srv/repo"), SHA).unwrap();
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn policies_path_rejects_malformed_sha_fail_closed() {
        for bad in ["", "00", "zz", &SHA[..63], &format!("{}A", &SHA[..63])] {
            assert_eq!(
                policies_path(Path::new("/srv/repo"), bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
        }
    }

    /// The policy store is its own namespace: a policy sha and a recipe sha
    /// that happen to collide must not resolve to the same blob.
    #[test]
    fn policies_path_is_a_distinct_namespace() {
        let root = Path::new("/srv/repo");
        assert_ne!(
            policies_path(root, SHA).unwrap(),
            recipes_path(root, SHA).unwrap()
        );
        assert!(policies_path(root, SHA)
            .unwrap()
            .starts_with("/srv/repo/policies"));
    }

    #[test]
    fn policies_path_for_matches_the_hex_spelling() {
        let digest = [0xabu8; 32];
        assert_eq!(
            policies_path_for(Path::new("/srv/repo"), &digest),
            policies_path(Path::new("/srv/repo"), &"ab".repeat(32)).unwrap()
        );
    }

    #[test]
    fn recipes_target_key_matches_recipes_path_minus_root() {
        let key = recipes_target_key(SHA).unwrap();
        let path = recipes_path(Path::new("/srv/repo"), SHA).unwrap();
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn recipes_path_rejects_malformed_sha_fail_closed() {
        for bad in ["", "00", "zz", &SHA[..63], &format!("{}A", &SHA[..63])] {
            assert_eq!(
                recipes_path(Path::new("/srv/repo"), bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
            assert!(recipes_target_key(bad).is_err());
        }
    }

    #[test]
    fn recipes_path_for_matches_string_form() {
        let mut digest = [0u8; 32];
        for (i, chunk) in SHA.as_bytes().chunks(2).enumerate() {
            digest[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        assert_eq!(
            recipes_path_for(Path::new("/srv/repo"), &digest),
            recipes_path(Path::new("/srv/repo"), SHA).unwrap()
        );
    }

    #[test]
    fn sources_path_rejects_malformed_sha_fail_closed() {
        for bad in ["", "00", "zz", &SHA[..63], &format!("{}A", &SHA[..63])] {
            assert_eq!(
                sources_path(Path::new("/srv/repo"), bad),
                Err(LayoutError::InvalidSha256(bad.to_string())),
                "expected rejection for {bad:?}"
            );
            assert!(sources_target_key(bad).is_err());
        }
        assert!(sources_path(Path::new("/srv/repo"), &LETTER_SHA.to_uppercase()).is_err());
    }

    #[test]
    fn sources_path_and_target_key_for_match_string_form() {
        let mut digest = [0u8; 32];
        for (i, chunk) in SHA.as_bytes().chunks(2).enumerate() {
            digest[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        assert_eq!(
            sources_path_for(Path::new("/srv/repo"), &digest),
            sources_path(Path::new("/srv/repo"), SHA).unwrap()
        );
        assert_eq!(sources_target_key_for(&digest), sources_target_key(SHA).unwrap());
    }

    #[test]
    fn provenance_stub_sits_beside_pkg_meta() {
        let meta = pkgs_path(Path::new("/srv/repo"), "gcc", "lib", "14.2.0", 3, "x86_64").unwrap();
        let stub = provenance_stub_path(Path::new("/srv/repo"), "gcc", "lib", "14.2.0", 3, "x86_64").unwrap();
        assert_eq!(stub, meta.with_file_name("provenance.toml"));
        assert_eq!(stub.parent(), meta.parent());
        assert_eq!(
            stub,
            PathBuf::from("/srv/repo/pkgs/gcc/lib/14.2.0/3/x86_64/provenance.toml")
        );
    }

    #[test]
    fn provenance_stub_encodes_unsafe_subpkg_like_pkg_meta() {
        let stub = provenance_stub_path(
            Path::new("/srv/repo"),
            "attr",
            "lang/en@boldquot",
            "2.5.2",
            1,
            "noarch",
        ).unwrap();
        assert_eq!(
            stub,
            PathBuf::from(
                "/srv/repo/pkgs/attr/lang/en\\x40boldquot/2.5.2/1/noarch/provenance.toml"
            )
        );
    }

    #[test]
    fn data_path_for_matches_string_form() {
        let mut digest = [0u8; 32];
        for (i, chunk) in SHA.as_bytes().chunks(2).enumerate() {
            let s = std::str::from_utf8(chunk).unwrap();
            digest[i] = u8::from_str_radix(s, 16).unwrap();
        }
        assert_eq!(
            data_path_for(Path::new("/srv/repo"), &digest),
            data_path(Path::new("/srv/repo"), SHA).unwrap()
        );
        assert_eq!(data_target_key_for(&digest), data_target_key(SHA).unwrap());
    }

    #[test]
    fn is_valid_sha256_hex_contract() {
        assert!(is_valid_sha256_hex(SHA));
        assert!(is_valid_sha256_hex(LETTER_SHA));
        assert!(!is_valid_sha256_hex(""));
        assert!(!is_valid_sha256_hex(&SHA[..63]));
        assert!(!is_valid_sha256_hex(&LETTER_SHA.to_uppercase()));
        assert!(!is_valid_sha256_hex(&format!("g{}", &SHA[..63])));
    }

    #[test]
    fn is_safe_path_component_contract() {
        for ok in ["gawk", "2.5.2", "x86_64", "stage-dev", "a_b-c.d", "en@boldquot"] {
            assert!(is_safe_path_component(ok), "expected safe: {ok:?}");
        }
        for bad in ["", ".", "..", ".hidden", "a/b", "a\\b", "../x", "..\\x"] {
            assert!(!is_safe_path_component(bad), "expected unsafe: {bad:?}");
        }
    }

    #[test]
    fn encode_subpkg_identity_on_safe_names() {
        // Most names are already in the safe set and pass through unchanged
        // -- existing on-disk layouts keep working.
        for n in &[
            "bin", "lib", "dev", "doc", "staticdev", "terminfo",
            "lang/en", "lang/fr", "lang/pt_BR",
        ] {
            assert_eq!(encode_subpkg_path(n), *n);
        }
    }

    #[test]
    fn encode_subpkg_escapes_posix_locale_modifier_and_codeset() {
        assert_eq!(
            encode_subpkg_path("lang/en@boldquot"),
            "lang/en\\x40boldquot"
        );
        assert_eq!(
            encode_subpkg_path("lang/en_US.UTF-8@boldquot"),
            "lang/en_US.UTF-8\\x40boldquot"
        );
        // Backslash itself escapes so the encoded form is unambiguously
        // decodable.
        assert_eq!(encode_subpkg_path("a\\b"), "a\\x5cb");
        // `/` stays a real separator: namespace nesting is preserved.
        assert_eq!(encode_subpkg_path("a/b/c"), "a/b/c");
    }

    #[test]
    fn encode_decode_round_trip() {
        for n in &[
            "bin",
            "lang/en@boldquot",
            "lang/en_US.UTF-8@boldquot",
            "lang/fr",
            "weird+name~with$chars",
            "tab\there",
            "spaced name",
        ] {
            let enc = encode_subpkg_path(n);
            let dec = decode_subpkg_path(&enc).expect("decode round-trip");
            assert_eq!(&dec, n, "round-trip mismatch for {n:?} -> {enc:?}");
        }
    }

    #[test]
    fn decode_rejects_malformed_escapes_and_unescaped_bytes() {
        assert!(decode_subpkg_path("trailing\\").is_err());
        assert!(decode_subpkg_path("bad\\y00").is_err()); // not \x
        assert!(decode_subpkg_path("hex\\xZZ").is_err()); // non-hex
        assert!(decode_subpkg_path("hex\\xa").is_err());  // truncated
        // Unescaped unsafe byte the encoder would have escaped.
        assert!(decode_subpkg_path("raw@here").is_err());
    }

    #[test]
    fn decode_errors_name_the_byte_offset() {
        let err = |s: &str| decode_subpkg_path(s).unwrap_err();
        assert_eq!(err("ab\\xa"), "malformed escape near byte 2");
        assert_eq!(err("ab\\xZ0"), "invalid hex digit at byte 4");
        assert_eq!(err("ab\\x0Z"), "invalid hex digit at byte 5");
        assert_eq!(err("ab\\x61"), "non-canonical escape of 0x61 at byte 2");
        assert_eq!(err("abc@"), "unescaped byte 0x40 at 3");
    }

    #[test]
    fn decode_rejects_dot_and_dotdot_path_components() {
        assert!(decode_subpkg_path("..").is_err());
        assert!(decode_subpkg_path("lang/..").is_err());
        assert!(decode_subpkg_path("lang/.").is_err());
        assert!(decode_subpkg_path("../escape").is_err());
        // A literal `..` constructed from escapes is still a `..` after
        // decode and must be rejected -- the encoder must not let it
        // through and the decoder is the second line of defence.
        assert!(decode_subpkg_path("\\x2e\\x2e").is_err());
    }

    #[test]
    fn decode_rejects_empty_components() {
        for bad in ["", "/x", "x/", "lang//en", "/"] {
            assert!(decode_subpkg_path(bad).is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn decode_rejects_non_canonical_and_nul_escapes() {
        for bad in ["\\x00", "a\\x00b", "\\x41", "lang/\\x2e", "a\\x2fb", "\\x5f"] {
            assert!(decode_subpkg_path(bad).is_err(), "expected rejection for {bad:?}");
        }
        assert_eq!(decode_subpkg_path("a\\x5cb").unwrap(), "a\\b");
    }

    fn all_strings(alphabet: &[char], max_len: usize) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut frontier = vec![String::new()];
        for _ in 0..max_len {
            frontier = frontier
                .iter()
                .flat_map(|s| alphabet.iter().map(move |c| format!("{s}{c}")))
                .collect();
            out.extend(frontier.iter().cloned());
        }
        out
    }

    #[test]
    fn decode_accepts_only_canonical_encodings_exhaustively() {
        let alphabet = ['a', '.', '/', '\\', 'x', '2', 'e', '0', '@'];
        for s in all_strings(&alphabet, 5) {
            if let Ok(n) = decode_subpkg_path(&s) {
                assert_eq!(encode_subpkg_path(&n), s, "non-canonical accept {s:?}");
                assert!(
                    n.split('/').all(|c| !c.is_empty() && c != "." && c != ".."),
                    "unsafe component accepted from {s:?}"
                );
            }
            let _ = parse_pkgs_target_key(&s);
            let _ = parse_pkgs_target_key(&format!("pkgs/n/{s}/1/1/x86_64/pkg-meta"));
        }
    }

    #[test]
    fn encode_decode_round_trip_exhaustively() {
        let alphabet = ['a', '.', '@', '/', ' ', '\\', '\u{e9}', '\0'];
        for n in all_strings(&alphabet, 4) {
            let decoded = decode_subpkg_path(&encode_subpkg_path(&n));
            let safe = n.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
                && !n.contains('\0');
            if safe {
                assert_eq!(decoded.as_deref(), Ok(n.as_str()), "round trip of {n:?}");
            } else {
                assert!(decoded.is_err(), "unsafe name {n:?} round-tripped");
            }
        }
    }

    #[test]
    fn parse_pkgs_target_key_rejects_empty_subpkg() {
        assert!(parse_pkgs_target_key("pkgs/a//1/1/x86_64/pkg-meta").is_none());
        assert!(parse_pkgs_target_key("pkgs/a/lang//1/1/x86_64/pkg-meta").is_none());
    }

    #[test]
    fn pkgs_path_encodes_unsafe_subpkg_components() {
        // attr's gettext locale-modifier subpackage produced exactly this
        // shape and broke sysroot assembly until the path encoder landed.
        let p = pkgs_path(
            Path::new("/srv/repo"),
            "attr",
            "lang/en@boldquot",
            "2.5.2",
            1,
            "noarch",
        ).unwrap();
        assert_eq!(
            p,
            PathBuf::from(
                "/srv/repo/pkgs/attr/lang/en\\x40boldquot/2.5.2/1/noarch/pkg-meta"
            )
        );
    }

    #[test]
    fn pkgs_builders_refuse_unsafe_components() {
        let root = Path::new("/srv/repo");
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            ("name", "..", "lib", "1.0", "x86_64"),
            ("name", ".", "lib", "1.0", "x86_64"),
            ("name", "", "lib", "1.0", "x86_64"),
            ("name", "a/b", "lib", "1.0", "x86_64"),
            ("version", "gcc", "lib", "..", "x86_64"),
            ("version", "gcc", "lib", ".1", "x86_64"),
            ("arch", "gcc", "lib", "1.0", ".."),
            ("arch", "gcc", "lib", "1.0", "x86_64/../.."),
            ("subpkg", "gcc", "../x", "1.0", "x86_64"),
            ("subpkg", "gcc", "/etc", "1.0", "x86_64"),
            ("subpkg", "gcc", "a/../b", "1.0", "x86_64"),
            ("subpkg", "gcc", "a//b", "1.0", "x86_64"),
            ("subpkg", "gcc", "", "1.0", "x86_64"),
            ("subpkg", "gcc", "lang/.hidden", "1.0", "x86_64"),
            ("subpkg", "gcc", "lib/", "1.0", "x86_64"),
        ];
        for &(field, name, sub, ver, arch) in cases {
            let want = Some(LayoutError::UnsafeComponent {
                field,
                value: match field {
                    "name" => name,
                    "subpkg" => sub,
                    "version" => ver,
                    _ => arch,
                }
                .to_string(),
            });
            assert_eq!(pkgs_path(root, name, sub, ver, 1, arch).err(), want, "{name:?} {sub:?} {ver:?} {arch:?}");
            assert_eq!(pkgs_target_key(name, sub, ver, 1, arch).err(), want);
            assert!(provenance_stub_path(root, name, sub, ver, 1, arch).is_err());
        }
    }

    #[test]
    fn pkgs_version_dir_is_pkgs_path_parent() {
        let root = Path::new("/srv/repo");
        let dir = pkgs_version_dir(root, "attr", "lang/en@boldquot", "2.5.2", 1).unwrap();
        let meta = pkgs_path(root, "attr", "lang/en@boldquot", "2.5.2", 1, "noarch").unwrap();
        assert_eq!(dir.join("noarch").join("pkg-meta"), meta);
        assert!(pkgs_version_dir(root, "attr", "a/../b", "2.5.2", 1).is_err());
        assert!(pkgs_version_dir(root, "..", "lib", "2.5.2", 1).is_err());
        assert!(pkgs_version_dir(root, "attr", "lib", "..", 1).is_err());
    }

    #[test]
    fn unsafe_component_error_names_field_and_value() {
        let err = pkgs_target_key("gcc", "a/../b", "1.0", 1, "x86_64").unwrap_err();
        assert_eq!(err.to_string(), "unsafe subpkg path component: \"a/../b\"");
    }

    #[test]
    fn pkgs_path_full_shape() {
        let p = pkgs_path(
            Path::new("/srv/repo"),
            "gcc",
            "lib",
            "14.2.0",
            3,
            "x86_64",
        ).unwrap();
        assert_eq!(
            p,
            PathBuf::from("/srv/repo/pkgs/gcc/lib/14.2.0/3/x86_64/pkg-meta")
        );
    }

    #[test]
    fn pkgs_target_key_matches_pkgs_path_minus_root() {
        let key = pkgs_target_key("gcc", "lib", "14.2.0", 3, "x86_64").unwrap();
        let path = pkgs_path(
            Path::new("/srv/repo"),
            "gcc",
            "lib",
            "14.2.0",
            3,
            "x86_64",
        ).unwrap();
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn parse_pkgs_target_key_round_trips_forward_encoder() {
        for (name, sub, ver, rel, arch) in [
            ("gcc", "lib", "14.2.0", 3u64, "x86_64"),
            ("m4", "lang/bg", "1.4.19", 1, "x86_64"),
            ("attr", "lang/en@boldquot", "2.5.2", 1, "noarch"),
        ] {
            let key = pkgs_target_key(name, sub, ver, rel, arch).unwrap();
            let t = parse_pkgs_target_key(&key).expect("parse round-trip");
            assert_eq!(
                t,
                PkgsTarget {
                    name: name.to_string(),
                    subpkg: sub.to_string(),
                    version: ver.to_string(),
                    release: rel.to_string(),
                    arch: arch.to_string(),
                }
            );
        }
    }

    #[test]
    fn parse_pkgs_target_key_decodes_locale_modifier_subpkg() {
        let on_disk = encode_subpkg_path("lang/en@boldquot");
        assert_eq!(on_disk, "lang/en\\x40boldquot");
        let t = parse_pkgs_target_key(&format!(
            "pkgs/attr/{on_disk}/2.5.2/1/noarch/pkg-meta"
        ))
        .unwrap();
        assert_eq!(t.subpkg, "lang/en@boldquot");
        assert_eq!(t.name, "attr");
        assert_eq!((t.version.as_str(), t.release.as_str(), t.arch.as_str()), ("2.5.2", "1", "noarch"));
    }

    #[test]
    fn parse_pkgs_target_key_rejects_wrong_shape() {
        assert!(parse_pkgs_target_key("pkgs/a/bin/1/1/x86_64/junk").is_none());
        assert!(parse_pkgs_target_key("pkgs/a/bin/1/1/x86_64").is_none());
        assert!(parse_pkgs_target_key("composer/x").is_none());
        assert!(parse_pkgs_target_key("pkgs/bad-shape").is_none());
        // Empty positional segment (a `//` in the key) is rejected.
        assert!(parse_pkgs_target_key("pkgs/a/bin//1/x86_64/pkg-meta").is_none());
        // A subpkg the encoder would never emit (unescaped `@`) fails decode.
        assert!(parse_pkgs_target_key("pkgs/a/lang@bad/1/1/x86_64/pkg-meta").is_none());
    }

    #[test]
    fn tmp_path_appends_dot_tmp_to_bare_name() {
        // `with_extension` would clobber existing extensions;
        // ensure tmp_path appends rather than replaces.
        assert_eq!(
            tmp_path(Path::new("/m/timestamp.json")),
            PathBuf::from("/m/timestamp.json.tmp")
        );
        assert_eq!(
            tmp_path(Path::new("/x/pkg-meta")),
            PathBuf::from("/x/pkg-meta.tmp")
        );
    }

    #[test]
    fn atomic_write_creates_parent_and_renames() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("nested/deep/file");
        atomic_write(&target, b"payload").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"payload");
        let names: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["file"]);
    }

    #[test]
    fn atomic_write_concurrent_same_destination_leaves_one_whole_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("shared");
        let payloads: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 256 * 1024]).collect();
        std::thread::scope(|scope| {
            for p in &payloads {
                let target = &target;
                scope.spawn(move || {
                    for _ in 0..4 {
                        atomic_write(target, p).unwrap();
                    }
                });
            }
        });
        let got = std::fs::read(&target).unwrap();
        assert!(payloads.contains(&got), "interleaved or truncated payload");
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn atomic_write_overwrites_existing_file_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("a");
        std::fs::write(&target, b"before").unwrap();
        atomic_write(&target, b"after").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"after");
    }

    #[test]
    fn atomic_write_streamed_writes_via_closure() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("streamed");
        atomic_write_streamed(&target, |f| {
            f.write_all(b"part1-")?;
            f.write_all(b"part2")
        })
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"part1-part2");
    }

    #[test]
    fn atomic_write_streamed_closure_error_leaves_no_trace() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("fail");
        let err = atomic_write_streamed(&target, |_| {
            Err(std::io::Error::other("writer bailed"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "writer bailed");
        assert!(!target.exists());
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
    }

    #[test]
    fn pkg_meta_paths_finds_files_at_varying_depth_and_ignores_others() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta, plus a shallower
        // one and some decoys that must NOT be collected.
        let deep = root.join("pkgs/foo/bin/1.0/1/x86_64");
        let shallow = root.join("pkgs/bar");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(&shallow).unwrap();
        std::fs::write(deep.join("pkg-meta"), b"a").unwrap();
        std::fs::write(shallow.join("pkg-meta"), b"b").unwrap();
        std::fs::write(deep.join("payload.tar"), b"c").unwrap(); // decoy file
        std::fs::create_dir_all(root.join("pkgs/foo/bin/1.0/1/pkg-meta")).unwrap(); // decoy dir

        let mut found: Vec<PathBuf> = pkg_meta_paths(root).map(Result::unwrap).collect();
        found.sort();
        let mut want = vec![deep.join("pkg-meta"), shallow.join("pkg-meta")];
        want.sort();
        assert_eq!(found, want);
    }

    #[test]
    fn pkg_meta_paths_empty_tree_yields_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("pkgs/foo")).unwrap();
        assert_eq!(pkg_meta_paths(tmp.path()).count(), 0);
    }

    #[test]
    fn pkg_meta_paths_unreadable_subdir_yields_err_and_keeps_walking() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let good = root.join("pkgs/foo/bin/1.0/1/x86_64");
        let locked = root.join("pkgs/locked");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::create_dir_all(locked.join("bin")).unwrap();
        std::fs::write(good.join("pkg-meta"), b"a").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = std::fs::read_dir(&locked).is_ok();
        let results: Vec<_> = pkg_meta_paths(root).collect();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if readable_anyway {
            return;
        }
        let oks: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(oks, [&good.join("pkg-meta")]);
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
    }

    #[test]
    fn atomic_write_rootless_path_is_invalid_input() {
        let err = atomic_write(Path::new("/"), b"").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn parse_pkgs_target_key_rejects_too_few_segments() {
        assert!(parse_pkgs_target_key("pkgs/a/1/1/x86_64/pkg-meta").is_none());
        assert!(parse_pkgs_target_key("pkgs/pkg-meta").is_none());
        assert!(parse_pkgs_target_key("").is_none());
    }

    #[test]
    fn pkg_meta_paths_absent_root_yields_one_err() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let results: Vec<_> = pkg_meta_paths(&missing).collect();
        assert_eq!(results.len(), 1);
        assert!(results[0].is_err());
    }

    #[test]
    fn relative_to_root_strips_when_under() {
        let s = relative_to_root(Path::new("/srv/repo"), Path::new("/srv/repo/data/aa/bb/cc"));
        assert_eq!(s, "data/aa/bb/cc");
    }

    #[test]
    fn relative_to_root_falls_back_when_not_under() {
        let s = relative_to_root(Path::new("/srv/repo"), Path::new("/other/path"));
        assert_eq!(s, "/other/path");
    }
}
