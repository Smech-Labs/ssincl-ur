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
pub mod provenance;
mod error;
mod head;
pub mod index;
mod parse;
pub mod spdx;
mod validate;

pub use error::Error;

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

    /// The script-interpreter namespace (shebang autodep). Requires-only:
    /// resolution matches the interpreter against shipped file manifests,
    /// so there is no `provides` side. See docs/design/autobuilder.md.
    pub fn interp() -> Self {
        Namespace("interp".to_string())
    }

    /// The compiled Rust crate namespace. A crate package provides
    /// `rustlib:<crate>` with an `abi` attribute carrying rustc's metadata
    /// hash; a consumer requires it at that exact hash. Build-provenance
    /// only -- honored by the build closure, skipped by the install
    /// resolver. See docs/design/rustlib-capability.md.
    pub fn rustlib() -> Self {
        Namespace("rustlib".to_string())
    }

    /// The perl module-ABI namespace. The capability is the interpreter
    /// version scoping `@INC`: the package shipping `/usr/lib/perl5/<V>/`
    /// provides `perlapi:<V>`, and one installing under `site_perl/<V>` or
    /// `vendor_perl/<V>` requires it. Build-provenance only -- honored by
    /// the build closure, skipped by the install resolver. Named after
    /// Debian's `perlapi-<version>` virtual package.
    /// See docs/design/abi-rebuild.md.
    pub fn perlapi() -> Self {
        Namespace("perlapi".to_string())
    }

    /// The perl module namespace: one capability per loadable module, named
    /// as perl names it (`perl:XML::Parser::Expat`). The package shipping
    /// `<tree>/XML/Parser/Expat.pm` provides it; a package whose shipped
    /// source says `use XML::Parser::Expat` requires it.
    ///
    /// Distinct from [`perlapi`](Self::perlapi), which is one capability per
    /// *interpreter* and exists to seed rebuilds. This is a real runtime
    /// edge -- a pure-perl module leaves no ELF and no shebang, so without
    /// it a module's dependencies are invisible to every other generator --
    /// and it resolves in every mode, unlike the build-provenance set.
    pub fn perl() -> Self {
        Namespace("perl".to_string())
    }

    /// The pkg-config module namespace. A package ships a `<module>.pc` under
    /// a pkgconfig dir and provides `pkgconfig:<module>`; a `-sys` crate build
    /// requires it (build-provenance -- the buildroot stages the provider's
    /// `dev`, the install resolver skips it). See docs/design (SYS-SYSTEMDEPS).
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

    /// A capability in the script-interpreter namespace. `name` is either
    /// an absolute path (`/usr/bin/perl`) or a bare basename (`perl`, the
    /// `#!/usr/bin/env` indirection).
    pub fn interp(name: impl Into<String>) -> Self {
        Capability::new(Namespace::interp(), name)
    }

    /// A capability in the compiled Rust crate namespace. `name` is the
    /// crate name; the metadata hash lives in the provide's `ProvideAttrs.abi`.
    pub fn rustlib(name: impl Into<String>) -> Self {
        Capability::new(Namespace::rustlib(), name)
    }

    /// A capability in the pkg-config module namespace. `name` is the module
    /// (a `.pc` basename without the extension, e.g. `glib-2.0`).
    pub fn pkgconfig(name: impl Into<String>) -> Self {
        Capability::new(Namespace::pkgconfig(), name)
    }

    /// A capability in the perl module-ABI namespace. `name` is the perl
    /// version scoping `@INC` (`5.44.0`), lifted from the install path.
    pub fn perlapi(name: impl Into<String>) -> Self {
        Capability::new(Namespace::perlapi(), name)
    }

    /// A capability in the perl module namespace. `name` is the module as
    /// perl spells it (`File::ShareDir`), not a path.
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
    fn basename(p: &str) -> &str {
        p.rsplit('/').next().unwrap_or(p)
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

/// Strict TOML parse with full schema validation; rejects unknown keys and bad shapes with line+column.
pub fn parse(bytes: &[u8]) -> Result<Manifest, Error> {
    parse::parse(bytes)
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
