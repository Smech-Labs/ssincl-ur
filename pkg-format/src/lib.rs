#![forbid(unsafe_code)]

use std::collections::BTreeMap;

mod canonical;
mod error;
mod parse;
mod spdx;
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
    pub files: Vec<FileEntry>,
    pub signature: Signature,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deps {
    pub requires: BTreeMap<String, String>,
    pub provides: BTreeMap<String, ProvideAttrs>,
    pub conflicts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvideAttrs {}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegularFile {
    pub path: String,
    pub mode: u32,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymlinkEntry {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub path: String,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub algorithm: String,
    pub public_key: String,
    pub value: String,
}

pub fn parse(bytes: &[u8]) -> Result<Manifest, Error> {
    parse::parse(bytes)
}

pub fn write(m: &Manifest) -> Vec<u8> {
    canonical::canonical_bytes(m)
}

pub fn canonical_bytes(m: &Manifest) -> Vec<u8> {
    canonical::canonical_bytes(m)
}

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
