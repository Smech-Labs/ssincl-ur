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

/// The v1 container: manifests only, every one schema 1. Bump on ANY change
/// to the encoding or to what [`retains_file`] keeps. Producers and consumers
/// both check it, so a bump makes an old artifact unreadable rather than
/// misread.
pub const VERSION: u16 = 1;

/// The v2 container: each entry carries its manifest schema and coordinate
/// ahead of a length-prefixed body, so a reader keeps an entry newer than it
/// understands as a [`Stub`] instead of failing the whole index. See
/// `docs/design/manifest-schema.md`, "The resolution index".
pub const VERSION_V2: u16 = 2;

/// Length of the trailing digest over the compressed body.
const DIGEST: usize = 32;

/// Fixed, since the bytes are hash-pinned. On Common, 19 saves 0.34 MiB of
/// 2.84 for 2.8 s on every publish.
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
// A manifest that cannot form a key is unpublishable; it still needs a
// total order, so it sorts first by its raw fields.
fn target_key(m: &Manifest) -> (Option<String>, [String; 4], u32) {
    let p = &m.package;
    let key = repo_layout::pkgs_target_key(&p.name, &p.subpkg, &p.version, p.release.into(), &p.arch);
    let raw = [p.name.clone(), p.subpkg.clone(), p.version.clone(), p.arch.clone()];
    (key.ok(), raw, p.release)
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
///
/// # Panics
///
/// On a manifest above schema 1, which v1 cannot express. Dropping it instead
/// would leave a pinned subpackage missing from the index, which a client
/// reads as shed and removes; that is what [`encode_v2`] is for.
pub fn encode<M: std::borrow::Borrow<Manifest>>(manifests: &[M]) -> Vec<u8> {
    encode_v1(manifests, Frame::Zstd, crate::schema::derive)
}

/// [`encode`] without compression, for a **local cache** that would rather
/// spend disk than the inflate on every read. Not for publication: the
/// artifact would be 45x larger over the wire for no gain.
pub fn encode_uncompressed<M: std::borrow::Borrow<Manifest>>(manifests: &[M]) -> Vec<u8> {
    encode_v1(manifests, Frame::Stored, crate::schema::derive)
}

/// [`encode`] in the v2 container, which carries any schema.
pub fn encode_v2<M: std::borrow::Borrow<Manifest>>(manifests: &[M]) -> Vec<u8> {
    encode_v2_with(manifests, Frame::Zstd, crate::schema::derive)
}

/// [`encode_uncompressed`] in the v2 container.
pub fn encode_v2_uncompressed<M: std::borrow::Borrow<Manifest>>(manifests: &[M]) -> Vec<u8> {
    encode_v2_with(manifests, Frame::Stored, crate::schema::derive)
}

fn encode_v1<M: std::borrow::Borrow<Manifest>>(
    manifests: &[M],
    frame: Frame,
    derive: fn(&Manifest) -> u32,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(manifests.len() * 400);
    put_u32(&mut body, manifests.len() as u32);
    for m in manifests {
        let m = m.borrow();
        let schema = derive(m);
        assert!(
            schema == 1,
            "{}/{} {}-{}: schema {schema} cannot be encoded in a v1 resolution index",
            m.package.name, m.package.subpkg, m.package.version, m.package.release
        );
        put_manifest(&mut body, m);
    }
    seal(VERSION, frame, &body)
}

fn encode_v2_with<M: std::borrow::Borrow<Manifest>>(
    manifests: &[M],
    frame: Frame,
    derive: fn(&Manifest) -> u32,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(manifests.len() * 420);
    put_u32(&mut body, manifests.len() as u32);
    let mut entry = Vec::new();
    for m in manifests {
        let m = m.borrow();
        entry.clear();
        put_body(&mut entry, m);
        put_entry(&mut body, derive(m), &m.package, &entry);
    }
    seal(VERSION_V2, frame, &body)
}

/// [`encode_v2`] with `derive` standing in for [`crate::schema_of`], for tests
/// that need entries in a schema nothing derives yet.
#[cfg(feature = "test-support")]
pub fn encode_v2_derived<M: std::borrow::Borrow<Manifest>>(manifests: &[M], derive: fn(&Manifest) -> u32) -> Vec<u8> {
    encode_v2_with(manifests, Frame::Zstd, derive)
}

/// One v2 entry: schema and coordinate, then the body behind its length, so a
/// reader that cannot decode the body can still step over it.
fn put_entry(out: &mut Vec<u8>, schema: u32, p: &PackageHeader, body: &[u8]) {
    put_u32(out, schema);
    put_package(out, p);
    put_u32(out, body.len() as u32);
    out.extend_from_slice(body);
}

fn seal(version: u16, frame: Frame, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() / 8 + 64);
    out.extend_from_slice(MAGIC);
    put_u16(&mut out, version);
    out.push(frame as u8);
    match frame {
        Frame::Zstd => out.extend_from_slice(&zstd::encode_all(body, ZSTD_LEVEL).expect("zstd encode")),
        Frame::Stored => out.extend_from_slice(body),
    }
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out
}

/// `None` for anything this build cannot read back exactly: a digest that
/// does not check out, wrong magic, wrong version, a frame that will not
/// inflate, truncation, trailing bytes, or a field that does not decode.
pub fn decode(bytes: &[u8]) -> Option<Vec<Manifest>> {
    let body = unseal(bytes, VERSION)?;
    let mut r = Reader { b: &body, at: 0 };
    let n = r.count()?;
    // A count is a length prefix out of a file, so it is not trusted to size
    // an allocation; the loop grows to what is actually there.
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(r.manifest()?);
    }
    (r.at == body.len()).then_some(out)
}

/// A v2 entry this build does not decode: the coordinate exists in the repo
/// at this build, which needs a different pkg to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    pub package: PackageHeader,
    pub schema: u32,
    pub reason: StubReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubReason {
    /// Above [`crate::SCHEMA`]: a newer pkg reads it.
    TooNew,
    /// Below [`crate::SCHEMA_MIN`]: retired, never installed.
    Retired,
}

/// A decoded v2 index: the manifests this build reads, in encoded order, and
/// a stub for every entry it does not.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub manifests: Vec<Manifest>,
    pub stubs: Vec<Stub>,
}

/// [`decode`] for the v2 container. `None` on the same failures, and on an
/// entry whose body does not decode exactly or whose schema disagrees with
/// what its content derives; an entry outside the readable range is a stub,
/// not a failure.
pub fn decode_v2(bytes: &[u8]) -> Option<Decoded> {
    decode_v2_with(bytes, crate::schema::REPO)
}

fn decode_v2_with(bytes: &[u8], rules: crate::schema::Rules) -> Option<Decoded> {
    let body = unseal(bytes, VERSION_V2)?;
    let mut r = Reader { b: &body, at: 0 };
    let n = r.count()?;
    let mut out = Decoded::default();
    for _ in 0..n {
        let schema = r.u32()?;
        if schema == 0 {
            return None;
        }
        let package = r.package()?;
        let len = r.u32()? as usize;
        let entry = r.take(len)?;
        let reason = match rules.check_range(schema) {
            Ok(()) => {
                let mut e = Reader { b: entry, at: 0 };
                let m = e.body(package)?;
                if e.at != entry.len() || rules.check_declared(schema, &m).is_err() {
                    return None;
                }
                out.manifests.push(m);
                continue;
            }
            Err(crate::Error::SchemaTooNew { .. }) => StubReason::TooNew,
            Err(_) => StubReason::Retired,
        };
        out.stubs.push(Stub { package, schema, reason });
    }
    (r.at == body.len()).then_some(out)
}

/// The body of a sealed blob of `version`, inflated: `None` unless the digest,
/// magic, version and frame all check out.
fn unseal(bytes: &[u8], version: u16) -> Option<std::borrow::Cow<'_, [u8]>> {
    let body_len = bytes.len().checked_sub(DIGEST)?;
    let (framed, want) = bytes.split_at(body_len);
    if Sha256::digest(framed).as_slice() != want {
        return None;
    }
    let rest = framed.strip_prefix(MAGIC.as_slice())?;
    let (got, rest) = rest.split_at_checked(2)?;
    if u16::from_le_bytes(got.try_into().ok()?) != version {
        return None;
    }
    let (frame, rest) = rest.split_first()?;
    match frame {
        f if *f == Frame::Stored as u8 => Some(std::borrow::Cow::Borrowed(rest)),
        f if *f == Frame::Zstd as u8 => Some(std::borrow::Cow::Owned(inflate(rest, MAX_INFLATED)?)),
        _ => None,
    }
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

fn put_constraints(out: &mut Vec<u8>, m: &BTreeMap<Capability, String>) {
    put_u32(out, m.len() as u32);
    for (c, v) in m {
        put_cap(out, c);
        put_str(out, v);
    }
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
    put_package(out, &m.package);
    put_body(out, m);
}

fn put_package(out: &mut Vec<u8>, p: &PackageHeader) {
    put_str(out, &p.name);
    put_str(out, &p.subpkg);
    put_str(out, &p.version);
    put_u32(out, p.release);
    put_str(out, &p.arch);
}

/// Everything after the coordinate. A later schema's additions go after what
/// this writes, so every body a reader understands decodes the same way.
fn put_body(out: &mut Vec<u8>, m: &Manifest) {
    put_str(out, &m.payload.algorithm);
    put_str(out, &m.payload.sha256);
    put_u64(out, m.payload.size);

    put_constraints(out, &m.deps.requires);
    put_u32(out, m.deps.provides.len() as u32);
    for (c, a) in &m.deps.provides {
        put_cap(out, c);
        put_opt_str(out, a.abi.as_deref());
    }
    put_constraints(out, &m.deps.conflicts);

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

    // Every element takes at least a byte, so a count past what is left can
    // only fail later; refusing it here bounds every loop by the input.
    fn count(&mut self) -> Option<u32> {
        let n = self.u32()?;
        (n as usize <= self.b[self.at..].len()).then_some(n)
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
        let n = self.count()?;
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

    fn constraints(&mut self) -> Option<BTreeMap<Capability, String>> {
        let mut out = BTreeMap::new();
        for _ in 0..self.count()? {
            let c = self.cap()?;
            out.insert(c, self.string()?);
        }
        Some(out)
    }

    fn manifest(&mut self) -> Option<Manifest> {
        let package = self.package()?;
        self.body(package)
    }

    fn package(&mut self) -> Option<PackageHeader> {
        Some(PackageHeader {
            name: self.string()?,
            subpkg: self.string()?,
            version: self.string()?,
            release: self.u32()?,
            arch: self.string()?,
        })
    }

    fn body(&mut self, package: PackageHeader) -> Option<Manifest> {
        let payload = PayloadRef {
            algorithm: self.string()?,
            sha256: self.string()?,
            size: self.u64()?,
        };

        let requires = self.constraints()?;
        let mut provides = BTreeMap::new();
        for _ in 0..self.count()? {
            let c = self.cap()?;
            provides.insert(c, ProvideAttrs { abi: self.opt_string()? });
        }
        let conflicts = self.constraints()?;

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
        for _ in 0..self.count()? {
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
        for _ in 0..self.count()? {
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
    use super::*;
    use crate::schema::{REPO, Rules};
    use crate::tests_support::minimal;

    const TWO: Rules = Rules { min: 1, max: 2, derive: |_| 2 };

    fn named(name: &str) -> Manifest {
        let mut m = minimal();
        m.package.name = name.into();
        m
    }

    fn body_of(m: &Manifest) -> Vec<u8> {
        let mut b = Vec::new();
        put_body(&mut b, m);
        b
    }

    fn blob(entries: &[(u32, &PackageHeader, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        put_u32(&mut body, entries.len() as u32);
        for (schema, p, b) in entries {
            put_entry(&mut body, *schema, p, b);
        }
        seal(VERSION_V2, Frame::Stored, &body)
    }

    #[test]
    fn an_entry_newer_than_the_reader_is_a_stub_and_its_neighbours_decode() {
        let (a, future, c) = (named("a"), named("future"), named("c"));
        let bytes = blob(&[
            (1, &a.package, &body_of(&a)),
            (7, &future.package, b"a body only schema 7 knows how to read"),
            (1, &c.package, &body_of(&c)),
        ]);
        let got = decode_v2(&bytes).expect("a newer entry does not fail the index");
        assert_eq!(got.manifests, vec![a, c]);
        assert_eq!(
            got.stubs,
            vec![Stub { package: future.package, schema: 7, reason: StubReason::TooNew }]
        );
    }

    #[test]
    fn an_entry_below_the_floor_is_a_retired_stub() {
        let m = minimal();
        let bytes = blob(&[(1, &m.package, &body_of(&m))]);
        let got = decode_v2_with(&bytes, Rules { min: 2, ..TWO }).unwrap();
        assert!(got.manifests.is_empty());
        assert_eq!(got.stubs, vec![Stub { package: m.package, schema: 1, reason: StubReason::Retired }]);
    }

    #[test]
    fn a_schema_2_entry_round_trips_under_schema_2_rules() {
        let ms = vec![named("a"), named("b")];
        let bytes = encode_v2_with(&ms, Frame::Zstd, TWO.derive);
        assert_eq!(decode_v2_with(&bytes, TWO), Some(Decoded { manifests: ms.clone(), stubs: vec![] }));
        let stubs = decode_v2(&bytes).unwrap().stubs;
        assert_eq!(stubs.len(), 2, "this build reads schema 1 only");
        assert!(stubs.iter().all(|s| s.schema == 2 && s.reason == StubReason::TooNew));
    }

    #[test]
    fn an_entry_whose_schema_disagrees_with_its_content_fails_the_index() {
        let m = minimal();
        assert_eq!(decode_v2_with(&blob(&[(2, &m.package, &body_of(&m))]), Rules { max: 2, ..REPO }), None);
        assert_eq!(decode_v2_with(&blob(&[(1, &m.package, &body_of(&m))]), TWO), None);
    }

    #[test]
    fn a_malformed_entry_fails_the_index() {
        let m = minimal();
        let body = body_of(&m);
        assert_eq!(decode_v2(&blob(&[(0, &m.package, &body)])), None, "schema 0");
        let long = [body.as_slice(), b"x"].concat();
        assert_eq!(decode_v2(&blob(&[(1, &m.package, &long)])), None, "body not consumed");
        assert_eq!(decode_v2(&blob(&[(1, &m.package, &body[..body.len() - 1])])), None, "body short");

        let mut overrun = Vec::new();
        put_u32(&mut overrun, 1);
        put_u32(&mut overrun, 1);
        put_package(&mut overrun, &m.package);
        put_u32(&mut overrun, body.len() as u32 + 1);
        overrun.extend_from_slice(&body);
        assert_eq!(decode_v2(&seal(VERSION_V2, Frame::Stored, &overrun)), None, "length past the end");
    }

    #[test]
    #[should_panic(expected = "bare/bin 0-1: schema 2 cannot be encoded in a v1 resolution index")]
    fn v1_refuses_a_manifest_above_schema_1() {
        encode_v1(&[minimal()], Frame::Stored, TWO.derive);
    }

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
