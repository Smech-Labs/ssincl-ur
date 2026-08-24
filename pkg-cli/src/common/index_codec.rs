//! A compact binary encoding for a built index, so the next command does not
//! re-parse TOML to get it back.
//!
//! An [`Entry`] is a list of manifests plus two things that let a *rolled*
//! repo reuse most of it: the exact key of the input it was built from (a
//! match means the whole thing is still valid) and a per-manifest reuse
//! token, so a build whose input moved can keep the manifests whose token did
//! not and parse only the rest. Publishing one package into a 19,000-manifest
//! repo should cost one parse, not 19,000.
//!
//! Hand-rolled rather than a serde binary format: `pkg_format::Manifest` has
//! no derives, and adding a codec crate to the workspace is a shared-file
//! change and new signature surface for a purely local cache. The encoding is
//! private to this cache -- it is never published, never signed, and never
//! read by anything but the version of `pkg` that wrote it, so it is free to
//! change whenever [`VERSION`] is bumped.
//!
//! Decoding is total: every read is bounds-checked and any malformed byte
//! makes the whole blob a cache miss, never a partial or invented manifest.
//!
//! The blob carries a trailing sha256 of its own body, checked before a byte
//! of it is interpreted. Framing alone does not catch corruption *inside* a
//! string -- flipping one bit turns `bare` into `care` and decodes perfectly
//! -- and that would put a manifest into resolution that nothing ever
//! verified. The target cache re-hashes on every read for exactly this
//! reason; so does this. It costs a hash of a few MiB against a parse of a
//! hundred.

use sha2::{Digest, Sha256};

use pkg_format::{
    Capability, Deps, DirectoryEntry, Drops, FileEntry, License, LicenseFileEntry, Manifest, Meta,
    MultiInstallable, Namespace, PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
    SymlinkEntry,
};
use std::collections::BTreeMap;

const MAGIC: &[u8; 8] = b"PKGIDX\0\0";

/// Bump on ANY change to the encoding or to what a facet retains. It is part
/// of the cache key, so a bump orphans old entries rather than misreading
/// them; the sweep collects them.
pub const VERSION: u16 = 2;

/// One cached index.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// Hex digest of the exact input this was built from. Equal means the
    /// whole entry is still the right answer.
    pub exact: String,
    /// Per manifest, in order: an opaque string the producer can compare to
    /// decide "this one has not changed". The remote path uses the sha256
    /// `targets.json` pins the pkg-meta at; the local path uses the source
    /// path with its length and mtime.
    pub tokens: Vec<String>,
    pub manifests: Vec<Manifest>,
}

/// Generic over `&Manifest` as well as `Manifest` so a caller that already
/// holds an index can encode straight out of it rather than cloning 19,000
/// manifests to hand over a slice.
/// `tokens` must be one per manifest, in the same order.
pub fn encode<M: std::borrow::Borrow<Manifest>>(
    exact: &str,
    tokens: &[String],
    manifests: &[M],
) -> Vec<u8> {
    debug_assert_eq!(tokens.len(), manifests.len(), "one reuse token per manifest");
    // Roughly 300 bytes a head manifest, which beats growing from nothing
    // 19,000 times.
    let mut out = Vec::with_capacity(MAGIC.len() + 6 + DIGEST + manifests.len() * 400);
    out.extend_from_slice(MAGIC);
    put_u16(&mut out, VERSION);
    put_str(&mut out, exact);
    put_u32(&mut out, manifests.len() as u32);
    for (t, m) in tokens.iter().zip(manifests) {
        put_str(&mut out, t);
        put_manifest(&mut out, m.borrow());
    }
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out
}

/// Length of the trailing body digest.
const DIGEST: usize = 32;

/// `None` for anything this build cannot read back exactly: a body digest
/// that does not check out, wrong magic, wrong version, truncated, trailing
/// bytes, or a field that does not decode.
pub fn decode(bytes: &[u8]) -> Option<Entry> {
    let body_len = bytes.len().checked_sub(DIGEST)?;
    let (body, want) = bytes.split_at(body_len);
    if Sha256::digest(body).as_slice() != want {
        return None;
    }
    let mut r = Reader { b: body, at: 0 };
    if r.take(MAGIC.len())? != MAGIC {
        return None;
    }
    if r.u16()? != VERSION {
        return None;
    }
    let exact = r.string()?;
    let n = r.u32()? as usize;
    // A count is a length prefix from a file on disk, so it is not trusted to
    // size an allocation; the loops grow to what is actually there.
    let mut tokens = Vec::new();
    let mut manifests = Vec::new();
    for _ in 0..n {
        tokens.push(r.string()?);
        manifests.push(r.manifest()?);
    }
    // Trailing bytes mean this is not the blob we think it is.
    (r.at == body.len()).then_some(Entry { exact, tokens, manifests })
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn put_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(s) => {
            out.push(1);
            put_str(out, s);
        }
        None => out.push(0),
    }
}

fn put_str_map(out: &mut Vec<u8>, m: &BTreeMap<String, String>) {
    put_u32(out, m.len() as u32);
    for (k, v) in m {
        put_str(out, k);
        put_str(out, v);
    }
}

fn put_cap(out: &mut Vec<u8>, c: &Capability) {
    put_str(out, c.namespace.as_str());
    put_str(out, &c.name);
}

fn put_manifest(out: &mut Vec<u8>, m: &Manifest) {
    put_str(out, &m.package.name);
    put_str(out, &m.package.subpkg);
    put_str(out, &m.package.version);
    put_u32(out, m.package.release);
    put_str(out, &m.package.arch);

    put_str(out, &m.payload.algorithm);
    put_str(out, &m.payload.sha256);
    put_u64(out, m.payload.size);

    put_u32(out, m.deps.requires.len() as u32);
    for (c, v) in &m.deps.requires {
        put_cap(out, c);
        put_str(out, v);
    }
    put_u32(out, m.deps.provides.len() as u32);
    for (c, a) in &m.deps.provides {
        put_cap(out, c);
        put_opt_str(out, a.abi.as_deref());
    }
    put_u32(out, m.deps.conflicts.len() as u32);
    for (c, v) in &m.deps.conflicts {
        put_cap(out, c);
        put_str(out, v);
    }

    out.push(u8::from(m.multi_installable.enabled));

    put_str_map(out, &m.drops.sysusers);
    put_str_map(out, &m.drops.tmpfiles);
    put_str_map(out, &m.drops.preset);

    put_str(out, &m.license.spdx);
    put_u32(out, m.license.files.len() as u32);
    for f in &m.license.files {
        put_str(out, &f.path);
        put_str(out, &f.spdx);
    }

    put_str(out, &m.meta.description);
    put_str(out, &m.meta.homepage);
    put_str(out, &m.meta.summary);

    put_u32(out, m.files.len() as u32);
    for f in &m.files {
        match f {
            FileEntry::Regular(r) => {
                out.push(0);
                put_str(out, &r.path);
                put_u32(out, r.mode);
                put_str(out, &r.sha256);
                put_u64(out, r.size);
                put_u32(out, r.uid);
                put_u32(out, r.gid);
                put_opt_str(out, r.build_id.as_deref());
            }
            FileEntry::Symlink(s) => {
                out.push(1);
                put_str(out, &s.path);
                put_str(out, &s.target);
                put_u32(out, s.uid);
                put_u32(out, s.gid);
            }
            FileEntry::Directory(d) => {
                out.push(2);
                put_str(out, &d.path);
                put_u32(out, d.mode);
                put_u32(out, d.uid);
                put_u32(out, d.gid);
            }
        }
    }

    put_str(out, &m.signature.algorithm);
    put_str(out, &m.signature.public_key);
    put_str(out, &m.signature.value);
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        std::str::from_utf8(self.take(n)?).ok().map(str::to_string)
    }

    fn opt_string(&mut self) -> Option<Option<String>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.string()?)),
            _ => None,
        }
    }

    fn str_map(&mut self) -> Option<BTreeMap<String, String>> {
        let n = self.u32()?;
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let k = self.string()?;
            m.insert(k, self.string()?);
        }
        Some(m)
    }

    fn cap(&mut self) -> Option<Capability> {
        let ns = Namespace::new(self.string()?).ok()?;
        Some(Capability::new(ns, self.string()?))
    }

    fn manifest(&mut self) -> Option<Manifest> {
        let package = PackageHeader {
            name: self.string()?,
            subpkg: self.string()?,
            version: self.string()?,
            release: self.u32()?,
            arch: self.string()?,
        };
        let payload = PayloadRef {
            algorithm: self.string()?,
            sha256: self.string()?,
            size: self.u64()?,
        };

        let mut requires = BTreeMap::new();
        for _ in 0..self.u32()? {
            let c = self.cap()?;
            requires.insert(c, self.string()?);
        }
        let mut provides = BTreeMap::new();
        for _ in 0..self.u32()? {
            let c = self.cap()?;
            provides.insert(c, ProvideAttrs { abi: self.opt_string()? });
        }
        let mut conflicts = BTreeMap::new();
        for _ in 0..self.u32()? {
            let c = self.cap()?;
            conflicts.insert(c, self.string()?);
        }

        let multi_installable = MultiInstallable {
            enabled: match self.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            },
        };
        let drops = Drops {
            sysusers: self.str_map()?,
            tmpfiles: self.str_map()?,
            preset: self.str_map()?,
        };

        let spdx = self.string()?;
        let mut license_files = Vec::new();
        for _ in 0..self.u32()? {
            license_files.push(LicenseFileEntry {
                path: self.string()?,
                spdx: self.string()?,
            });
        }
        let license = License { spdx, files: license_files };

        let meta = Meta {
            description: self.string()?,
            homepage: self.string()?,
            summary: self.string()?,
        };

        let mut files = Vec::new();
        for _ in 0..self.u32()? {
            files.push(match self.u8()? {
                0 => FileEntry::Regular(RegularFile {
                    path: self.string()?,
                    mode: self.u32()?,
                    sha256: self.string()?,
                    size: self.u64()?,
                    uid: self.u32()?,
                    gid: self.u32()?,
                    build_id: self.opt_string()?,
                }),
                1 => FileEntry::Symlink(SymlinkEntry {
                    path: self.string()?,
                    target: self.string()?,
                    uid: self.u32()?,
                    gid: self.u32()?,
                }),
                2 => FileEntry::Directory(DirectoryEntry {
                    path: self.string()?,
                    mode: self.u32()?,
                    uid: self.u32()?,
                    gid: self.u32()?,
                }),
                _ => return None,
            });
        }

        let signature = Signature {
            algorithm: self.string()?,
            public_key: self.string()?,
            value: self.string()?,
        };

        Some(Manifest {
            package,
            payload,
            deps: Deps { requires, provides, conflicts },
            multi_installable,
            drops,
            license,
            meta,
            files,
            signature,
        })
    }
}
