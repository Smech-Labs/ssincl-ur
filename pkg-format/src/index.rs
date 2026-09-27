//! The **resolution index**: every current manifest in a repo, minus the
//! `[[files]]` bulk, as one compact signed artifact.
//!
//! A client resolving against a repo needs the header, payload ref and deps
//! of every current package, and almost none of the file lists -- on Common
//! that is about 25 MiB of the 113 MiB the manifests occupy, and 2.7 MiB once
//! compressed. Fetching it as one target instead of 19,189 individual
//! `pkg-meta` GETs is the difference between a cold client being O(repo) and
//! O(one file); see `repo-server`'s publish side and `pkg-cli`'s consume side.
//!
//! **What an entry retains** is fixed here rather than chosen per caller,
//! because it is now a published contract: everything outside `[[files]]`,
//! plus the file entries resolution actually reads. [`retains_file`] is that
//! rule, and [`facet`] is the one way to produce an entry from manifest bytes,
//! so the producer and the consumer cannot drift.
//!
//! **Order is the caller's** and this does not sort. `pkg-resolve`'s
//! `RepoIndex` reports candidates in insertion order, so re-encoding a set in
//! a different order is a different index. A *published* artifact must
//! therefore be encoded in a canonical order -- see [`canonical_order`] --
//! while a local cache is free to preserve whatever order it built.
//!
//! Decoding is total: every read is bounds-checked, and any malformed byte
//! makes the whole blob nothing rather than a partial or invented manifest.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::{
    Capability, Deps, DirectoryEntry, Drops, FileEntry, License, LicenseFileEntry, Manifest, Meta,
    MultiInstallable, Namespace, PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
    SymlinkEntry,
};

const MAGIC: &[u8; 8] = b"PKGRIDX\0";

/// Bump on ANY change to the encoding or to what [`retains_file`] keeps.
/// Producers and consumers both check it, so a bump makes an old artifact
/// unreadable rather than misread.
pub const VERSION: u16 = 1;

/// Length of the trailing digest over the compressed body.
const DIGEST: usize = 32;

/// zstd level, fixed because the bytes are hash-pinned: two publishers
/// compressing the same set differently would produce two hashes for one
/// index.
///
/// Measured over Common's 19,329-manifest current set (21.43 MiB stored):
///
/// ```text
/// -1    2.74 MiB   encode 0.02s
/// -3    2.84 MiB   encode 0.04s
/// -9    2.86 MiB   encode 0.12s
/// -19   2.50 MiB   encode 2.86s
/// ```
///
/// The shape of the data does the compressing, not the level. 19 buys 0.34
/// MiB for 2.8 seconds on every roll, and a repo rolls on every publish, so
/// the default wins: a third of a megabyte across a fleet is not worth three
/// seconds per publish on the publisher.
const ZSTD_LEVEL: i32 = 3;

/// The file entries a resolution index keeps.
///
/// `pkg-resolve` reads a manifest's file list in exactly one place: an
/// `interp:` capability is satisfied by *shipping* the interpreter, matched
/// either as an exact absolute path or by basename under a canonical PATH dir
/// (`provides_interp`). So those are the entries that must survive, and
/// nothing else has to.
///
/// [`crate::provided_abi_token`] also reads the file list -- for the realname
/// behind a soname provided without an explicit `abi` attribute -- but
/// [`crate::parse_head`] retains those on its own account, whatever this says.
/// Dropping them would make a provider look bare, and a bare provider
/// satisfies any interface floor unconditionally: a silent relaxation of
/// resolution rather than a loud break.
///
/// An absolute `interp:` key naming something outside these dirs cannot be
/// answered from an index. No such key exists in the published chain today;
/// a consumer that cares must check for one and fall back to whole manifests.
pub fn retains_file(path: &str) -> bool {
    matches!(
        path.rsplit_once('/'),
        Some(("/usr/bin", _)) | Some(("/usr/sbin", _))
    )
}

/// Produce one index entry from a manifest's bytes: a strict parse that skips
/// the `[[files]]` bulk, keeping what [`retains_file`] names.
///
/// The single way an entry is made. A producer that hand-rolled the same
/// projection would be free to drift from the consumer's expectations, and
/// the drift would show up as a resolution that silently answers differently.
pub fn facet(bytes: &[u8]) -> Result<Manifest, crate::Error> {
    crate::parse_head(bytes, &retains_file)
}

/// Sort into the order a *published* index must be encoded in: by the
/// coordinates that name a package in a repo, which is the order its
/// `pkgs/...` target keys sort in. Deterministic, so the same current set
/// always produces byte-identical bytes and a roll that changed nothing does
/// not churn the artifact's hash.
pub fn canonical_order(manifests: &mut [Manifest]) {
    manifests.sort_by_cached_key(target_key);
}

/// The `pkgs/...` target key a manifest is published under. Sorting by this
/// exact string is what makes a published index agree with the order a client
/// walking `targets.json` would build: TUF target maps are keyed by this
/// string, so a client iterating them inserts in byte order. Sorting by the
/// component tuple instead would be *a* deterministic order but not *that*
/// one -- release 10 sorts before 9 as a string, and the two paths would
/// hand `RepoIndex` different candidate orders for a multi-installable id.
fn target_key(m: &Manifest) -> String {
    repo_layout::pkgs_target_key(
        &m.package.name,
        &m.package.subpkg,
        &m.package.version,
        m.package.release.into(),
        &m.package.arch,
    )
}

/// How the manifest list is framed inside the blob. The frame is recorded in
/// the header, so [`decode`] reads either without being told.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Frame {
    /// Verbatim. Bigger on disk, and skips an inflate on every read.
    Stored = 0,
    /// zstd. What a published artifact uses: it crosses a network once per
    /// client and 45x smaller is worth a few milliseconds.
    Zstd = 1,
}

/// Encode `manifests`, in the order given, for **publication**: zstd-framed,
/// which is what makes the artifact worth fetching instead of the manifests
/// it summarizes.
///
/// Layout: magic, version, frame byte, the framed manifest list, then a
/// sha256 over everything before it. The digest is not a trust claim -- the
/// artifact is hash-pinned in signed metadata for that -- it is what makes a
/// bit flipped inside a string a decode failure rather than a different,
/// perfectly valid manifest. Compression makes that essential rather than
/// merely prudent: a flip inside a zstd frame corrupts everything after it.
pub fn encode<M: std::borrow::Borrow<Manifest>>(manifests: &[M]) -> Vec<u8> {
    encode_framed(manifests, Frame::Zstd)
}

/// [`encode`] without compression, for a **local cache** that would rather
/// spend disk than the inflate on every read. Not for publication: the
/// artifact would be 45x larger over the wire for no gain.
pub fn encode_uncompressed<M: std::borrow::Borrow<Manifest>>(manifests: &[M]) -> Vec<u8> {
    encode_framed(manifests, Frame::Stored)
}

fn encode_framed<M: std::borrow::Borrow<Manifest>>(manifests: &[M], frame: Frame) -> Vec<u8> {
    let mut body = Vec::with_capacity(manifests.len() * 400);
    put_u32(&mut body, manifests.len() as u32);
    for m in manifests {
        put_manifest(&mut body, m.borrow());
    }
    let mut out = Vec::with_capacity(body.len() / 8 + 64);
    out.extend_from_slice(MAGIC);
    put_u16(&mut out, VERSION);
    out.push(frame as u8);
    match frame {
        // Level is fixed rather than a parameter: the bytes are hash-pinned,
        // so two publishers compressing the same set differently would
        // produce two hashes for one index.
        Frame::Zstd => out
            .extend_from_slice(&zstd::encode_all(body.as_slice(), ZSTD_LEVEL).expect("zstd encode")),
        Frame::Stored => out.extend_from_slice(&body),
    }
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out
}

/// `None` for anything this build cannot read back exactly: a digest that
/// does not check out, wrong magic, wrong version, a frame that will not
/// inflate, truncation, trailing bytes, or a field that does not decode.
pub fn decode(bytes: &[u8]) -> Option<Vec<Manifest>> {
    let body_len = bytes.len().checked_sub(DIGEST)?;
    let (framed, want) = bytes.split_at(body_len);
    if Sha256::digest(framed).as_slice() != want {
        return None;
    }
    let rest = framed.strip_prefix(MAGIC.as_slice())?;
    let (version, rest) = rest.split_at_checked(2)?;
    if u16::from_le_bytes(version.try_into().ok()?) != VERSION {
        return None;
    }
    let (frame, rest) = rest.split_first()?;
    let body = match frame {
        f if *f == Frame::Stored as u8 => std::borrow::Cow::Borrowed(rest),
        f if *f == Frame::Zstd as u8 => std::borrow::Cow::Owned(inflate(rest, MAX_INFLATED)?),
        _ => return None,
    };
    let mut r = Reader { b: &body, at: 0 };
    let n = r.u32()? as usize;
    // A count is a length prefix out of a file, so it is not trusted to size
    // an allocation; the loop grows to what is actually there.
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(r.manifest()?);
    }
    (r.at == body.len()).then_some(out)
}

/// Inflated-size ceiling. A repo ten times the size of Common still fits.
const MAX_INFLATED: usize = 1 << 30;

// The cap is enforced while inflating: the digest only covers the compressed
// bytes, so whoever writes the blob chooses how large the frame claims to be.
fn inflate(frame: &[u8], cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    zstd::stream::read::Decoder::new(frame)
        .ok()?
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= cap).then_some(out)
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

#[cfg(test)]
mod tests {
    use super::inflate;

    #[test]
    fn inflate_stops_at_the_cap_instead_of_after_the_frame() {
        let frame = zstd::encode_all(vec![0u8; 4097].as_slice(), 3).unwrap();
        assert_eq!(inflate(&frame, 4096), None);
        assert_eq!(inflate(&frame, 4097).map(|b| b.len()), Some(4097));
    }

    #[test]
    fn inflate_rejects_a_frame_that_is_not_zstd() {
        assert_eq!(inflate(b"not a zstd frame", 4096), None);
    }
}
