#![forbid(unsafe_code)]
//! TOML manifest schema, parser, writer, and canonical-bytes serializer
//! for the urlinux `pkg-meta` wire format.
//!
//! Foundation crate. The types here are the contract every downstream
//! crate operates on; the format itself is specified in
//! `docs/design/format.md`.

use std::collections::BTreeMap;

mod canonical;
pub mod contents;
mod error;
mod parse;
mod spdx;
mod validate;

pub use error::Error;

/// Parsed `pkg-meta` document: identity, payload binding, deps, drops, file table, signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub package: PackageHeader,
    pub payload: PayloadRef,
    pub deps: Deps,
    pub multi_installable: MultiInstallable,
    pub drops: Drops,
    pub license: License,
    pub files: Vec<FileEntry>,
    pub signature: Signature,
}

/// Identity tuple `(name, subpkg, version, release, arch)` -- the package coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageHeader {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
}

/// Cryptographic binding from the manifest to its `pkg-data` blob: algorithm, sha256, size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadRef {
    pub algorithm: String,
    pub sha256: String,
    pub size: u64,
}

/// Dependency relations: `requires`, `provides`, `conflicts`. Keys are `name/subpkg`; values are version constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deps {
    pub requires: BTreeMap<String, String>,
    pub provides: BTreeMap<String, ProvideAttrs>,
    pub conflicts: BTreeMap<String, String>,
}

/// Per-provide attribute bag. Empty today; reserved so adding flags later is non-breaking on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvideAttrs {}

/// Opt-in flag for kernel-style side-by-side installs of multiple versions; default `false`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MultiInstallable {
    pub enabled: bool,
}

/// `/usr/lib`-shipped configuration drops (sysusers/tmpfiles/preset), keyed by filename.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drops {
    pub sysusers: BTreeMap<String, String>,
    pub tmpfiles: BTreeMap<String, String>,
    pub preset: BTreeMap<String, String>,
}

/// Top-level SPDX expression plus the per-file license map produced by askalono.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct License {
    pub spdx: String,
    pub files: Vec<LicenseFileEntry>,
}

/// One entry in `[license].files`: a payload path and the SPDX expression scanned for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseFileEntry {
    pub path: String,
    pub spdx: String,
}

/// One row of the `[[files]]` table: regular file, symlink, or directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEntry {
    Regular(RegularFile),
    Symlink(SymlinkEntry),
    Directory(DirectoryEntry),
}

impl FileEntry {
    /// Filesystem path of the entry, regardless of variant.
    pub fn path(&self) -> &str {
        match self {
            FileEntry::Regular(r) => &r.path,
            FileEntry::Symlink(s) => &s.path,
            FileEntry::Directory(d) => &d.path,
        }
    }
}

/// Regular file entry: path, octal mode, sha256 over the file's
/// contents in the payload, size, owning uid/gid, and an optional
/// ELF build-id.
///
/// `uid` and `gid` are numeric (resolved at staging time against
/// the assembled sysroot's `sysusers.d` registry). Default `0` is
/// accurate today: pkg-sandbox's install phase maps the operator
/// to namespace-root only, so every file in the staging tree is
/// `0:0`. When pkg-sandbox grows multi-range uid maps (driven by
/// `sysusers`-style recipes), staging captures the real values
/// from inode and they land here verbatim.
///
/// `build_id` is the lowercase-hex GNU build-id read from the ELF
/// `.note.gnu.build-id` note, `None` for non-ELF files or ELF
/// without the note. Unlike uid/gid it is not defaulted on the
/// wire -- the canonical writer emits the key only when present.
/// See `docs/design/debuginfo.md`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegularFile {
    pub path: String,
    pub mode: u32,
    pub sha256: String,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub build_id: Option<String>,
}

/// Symlink entry: link path, link target, and owning uid/gid.
/// Symlink ownership is rarely material at runtime (the target's
/// ownership controls access), but tar/cpio archives preserve it
/// and the wire format records it for round-trip fidelity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymlinkEntry {
    pub path: String,
    pub target: String,
    pub uid: u32,
    pub gid: u32,
}

/// Directory entry: path, octal mode, and owning uid/gid. Owned
/// directories the package is responsible for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Detached signature over the canonical-form bytes of the rest of the manifest.
///
/// Algorithm is allowlisted (currently `ed25519` only); `public_key` and `value`
/// are lowercase hex with algorithm-fixed length, shape-checked at parse time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub algorithm: String,
    pub public_key: String,
    pub value: String,
}

/// Strict TOML parse with full schema validation; rejects unknown keys and bad shapes with line+column.
pub fn parse(bytes: &[u8]) -> Result<Manifest, Error> {
    parse::parse(bytes)
}

/// Serialize a `Manifest` to its canonical wire bytes. Equivalent to [`canonical_bytes`].
pub fn write(m: &Manifest) -> Vec<u8> {
    canonical::canonical_bytes(m)
}

/// Deterministic, platform-independent canonical-bytes serialization -- the bytes the signature covers.
pub fn canonical_bytes(m: &Manifest) -> Vec<u8> {
    canonical::canonical_bytes(m)
}

/// Allowlist of architecture strings accepted in `[package].arch`.
pub const SUPPORTED_ARCHES: &[&str] = &[
    "x86_64",
    "aarch64",
    "i686",
    "armv7l",
    "armv7hl",
    "riscv64",
    "loongarch64",
    "ppc64le",
    "s390x",
    "noarch",
];
