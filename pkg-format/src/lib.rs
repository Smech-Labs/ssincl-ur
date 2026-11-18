#![forbid(unsafe_code)]
//! TOML manifest schema, parser, writer, and canonical-bytes serializer
//! for the Ur Project `pkg-meta` wire format.
//!
//! Foundation crate. The types here are the contract every downstream
//! crate operates on; the format itself is specified in
//! `docs/design/format.md`.

use std::collections::BTreeMap;

mod canonical;
pub mod contents;
pub mod floor;
pub mod provenance;
mod error;
mod head;
pub mod index;
mod parse;
mod schema;
pub mod spdx;
mod validate;

pub use error::Error;
pub use schema::{SCHEMA, SCHEMA_MIN, declared as declared_schema, derive as schema_of};
pub use validate::{check_name, check_subpkg};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub package: PackageHeader,
    pub payload: PayloadRef,
    pub deps: Deps,
    pub multi_installable: MultiInstallable,
    pub drops: Drops,
    pub license: License,
    pub meta: Meta,
    pub files: Vec<FileEntry>,
    pub signature: Signature,
}

/// Human-facing metadata from the recipe: one-line `description`,
/// project `homepage` URL, multi-line `summary` prose. All fields
/// default to empty; absent `[meta]` parses as all-empty, and the
/// canonical writer omits the table entirely when all three are
/// empty, so pre-`[meta]` manifests stay byte-identical (same
/// back-compat shape as the empty-deps anchor). Identical verbatim
/// across all subpackages of a source build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub description: String,
    pub homepage: String,
    pub summary: String,
}

impl Meta {
    pub fn is_empty(&self) -> bool {
        self.description.is_empty() && self.homepage.is_empty() && self.summary.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageHeader {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadRef {
    pub algorithm: String,
    pub sha256: String,
    pub size: u64,
}

/// A capability namespace -- the *kind* of a dependency capability
/// (`soname`, `package`, and future `python`/`lua`/`perl`/`pkgconfig`).
/// Validated newtype: a non-empty lowercase identifier `[a-z][a-z0-9_]*`.
/// The set is open -- a new ecosystem uses a new namespace string with no
/// pkg-format change; only the *shape* is enforced, so an unknown but
/// well-formed namespace parses and a malformed one is a hard error.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace(String);

impl Namespace {
    /// Construct a namespace, validating its shape.
    pub fn new(s: impl Into<String>) -> Result<Self, Error> {
        let s = s.into();
        validate::check_namespace(&s)?;
        Ok(Namespace(s))
    }

    pub fn soname() -> Self {
        Namespace("soname".to_string())
    }

    pub fn package() -> Self {
        Namespace("package".to_string())
    }

    /// Shebang autodep; requires-only, satisfied by shipped files.
    pub fn interp() -> Self {
        Namespace("interp".to_string())
    }

    /// Compiled Rust crates at rustc's metadata hash; build-only. See
    /// docs/design/rustlib-capability.md.
    pub fn rustlib() -> Self {
        Namespace("rustlib".to_string())
    }

    /// The perl version scoping `@INC`, after Debian's `perlapi-<version>`;
    /// build-only. See docs/design/abi-rebuild.md.
    pub fn perlapi() -> Self {
        Namespace("perlapi".to_string())
    }

    /// One per perl module; a runtime edge, since a pure-perl module leaves
    /// no ELF and no shebang for any other generator to see.
    pub fn perl() -> Self {
        Namespace("perl".to_string())
    }

    /// pkg-config modules, required by `-sys` crate builds; build-only.
    pub fn pkgconfig() -> Self {
        Namespace("pkgconfig".to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A namespaced capability -- the key of a dependency relation. `name` is
/// the capability within its `namespace` (a soname like `libc.so.6`, a
/// coordinate like `glibc/lib`, a module export). Ordered by
/// `(namespace, name)` so a `BTreeMap<Capability, _>` groups by namespace
/// for the `[deps.<rel>.<ns>]` canonical form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability {
    pub namespace: Namespace,
    pub name: String,
}

impl Capability {
    pub fn new(namespace: Namespace, name: impl Into<String>) -> Self {
        Capability {
            namespace,
            name: name.into(),
        }
    }

    pub fn soname(name: impl Into<String>) -> Self {
        Capability::new(Namespace::soname(), name)
    }

    pub fn package(name: impl Into<String>) -> Self {
        Capability::new(Namespace::package(), name)
    }

    /// `name` is an absolute path or a bare `#!/usr/bin/env` basename.
    pub fn interp(name: impl Into<String>) -> Self {
        Capability::new(Namespace::interp(), name)
    }

    /// See [`Namespace::rustlib`]; the hash is in `ProvideAttrs.abi`.
    pub fn rustlib(name: impl Into<String>) -> Self {
        Capability::new(Namespace::rustlib(), name)
    }

    /// See [`Namespace::pkgconfig`].
    pub fn pkgconfig(name: impl Into<String>) -> Self {
        Capability::new(Namespace::pkgconfig(), name)
    }

    /// See [`Namespace::perlapi`].
    pub fn perlapi(name: impl Into<String>) -> Self {
        Capability::new(Namespace::perlapi(), name)
    }

    /// See [`Namespace::perl`].
    pub fn perl(name: impl Into<String>) -> Self {
        Capability::new(Namespace::perl(), name)
    }
}

impl std::fmt::Display for Namespace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.namespace, self.name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deps {
    pub requires: BTreeMap<Capability, String>,
    pub provides: BTreeMap<Capability, ProvideAttrs>,
    pub conflicts: BTreeMap<Capability, String>,
}

/// Per-provide attribute bag. `abi` carries the libtool interface token of a
/// versioned soname -- the realname suffix beyond the soname (e.g. `42.1` for
/// `libgpg-error.so.0.42.1` providing `libgpg-error.so.0`), absent when the
/// realname equals the soname. Lets a consumer floor a soname require against
/// the interface it linked while the soname major stays stable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvideAttrs {
    pub abi: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MultiInstallable {
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drops {
    pub sysusers: BTreeMap<String, String>,
    pub tmpfiles: BTreeMap<String, String>,
    pub preset: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct License {
    pub spdx: String,
    pub files: Vec<LicenseFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseFileEntry {
    pub path: String,
    pub spdx: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEntry {
    Regular(RegularFile),
    Symlink(SymlinkEntry),
    Directory(DirectoryEntry),
}

impl FileEntry {
    pub fn path(&self) -> &str {
        match self {
            FileEntry::Regular(r) => &r.path,
            FileEntry::Symlink(s) => &s.path,
            FileEntry::Directory(d) => &d.path,
        }
    }
}

/// A regular file; `build_id` is the ELF GNU build-id, emitted only when
/// present (see `docs/design/debuginfo.md`).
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

/// The libtool interface token a manifest advertises for soname `soname`:
/// the realname suffix beyond `"<soname>."` (`libgpg-error.so.0.42.1`
/// providing `libgpg-error.so.0` yields `42.1`). Prefers the explicit
/// `abi` provide attribute (denormalized by the builder), falling back to
/// the realname found in the file manifest -- a `<soname>.<suffix>` regular
/// file or a `<soname> -> <soname>.<suffix>` symlink -- so a manifest
/// emitted before the `abi` attribute existed still yields its token.
///
/// `None` for a *bare* soname whose realname equals the soname (e.g.
/// OpenSSL's `libssl.so.3`): such a library carries no finer interface
/// generation, so the soname itself is the whole ABI contract. A consumer's
/// `>=` floor is therefore matched against a `Some` token but treated as
/// satisfied by a `None` (bare) provider -- see `pkg-resolve`.
pub fn provided_abi_token(manifest: &Manifest, soname: &str) -> Option<String> {
    if let Some(attrs) = manifest.deps.provides.get(&Capability::soname(soname)) {
        if let Some(abi) = &attrs.abi {
            return Some(abi.clone());
        }
    }
    let prefix = format!("{soname}.");
    for entry in &manifest.files {
        match entry {
            FileEntry::Regular(r) => {
                if let Some(rest) = basename(&r.path).strip_prefix(&prefix) {
                    return Some(rest.to_string());
                }
            }
            FileEntry::Symlink(s) => {
                if basename(&s.path) == soname {
                    if let Some(rest) = basename(&s.target).strip_prefix(&prefix) {
                        return Some(rest.to_string());
                    }
                }
            }
            FileEntry::Directory(_) => {}
        }
    }
    None
}

pub(crate) fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Strict TOML parse with full schema validation; rejects unknown keys and bad shapes with line+column.
/// The declared schema is checked first, against the range a repo manifest may have: a newer one is
/// [`Error::SchemaTooNew`], never an unknown-key error.
pub fn parse(bytes: &[u8]) -> Result<Manifest, Error> {
    parse::parse(bytes, schema::REPO)
}

/// [`parse`] for an installed record, which is read at every schema this build knows: raising
/// [`SCHEMA_MIN`] must never make a system unreadable to the pkg that upgrades it.
pub fn parse_installed(bytes: &[u8]) -> Result<Manifest, Error> {
    parse::parse(bytes, schema::INSTALLED)
}

pub use head::parse_head;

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

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    pub(crate) fn minimal() -> Manifest {
        Manifest {
            package: PackageHeader {
                name: "bare".into(),
                subpkg: "bin".into(),
                version: "0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "00".repeat(32), size: 0 },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            meta: Meta::default(),
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }
}
