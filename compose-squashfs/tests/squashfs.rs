//! compose-squashfs against the real mksquashfs, from a signed fixture closure.
//!
//! Tests that need mksquashfs skip when it is absent, unless
//! REQUIRE_MKSQUASHFS=1 turns the skip into a failure. Owner assertions run
//! the test again as uid 0 in a user namespace (`unshare`), with the caller's
//! subordinate ids mapped when it has them, as `pkg compose` does.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::{Composer, TriggerMode, compose};
use compose_squashfs::{Compression, IMAGE_EPOCH_SECS, RepoIndex, SquashfsOptions, open};
use pkg_format::{
    Deps, DirectoryEntry, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, RegularFile, Signature, SymlinkEntry,
};
use pkg_resolve::{Closure, Selected};
use sha2::{Digest, Sha256};

const NS_ENV: &str = "COMPOSE_SQUASHFS_TEST_NS";

fn mksquashfs_available() -> bool {
    let found = Command::new("mksquashfs").arg("-version").output().is_ok()
        && Command::new("unsquashfs").arg("-help").output().is_ok();
    if !found && std::env::var_os("REQUIRE_MKSQUASHFS").is_some_and(|v| v == "1") {
        panic!("REQUIRE_MKSQUASHFS=1 but mksquashfs/unsquashfs are not on PATH");
    }
    found
}

/// Where a test body runs: here, as uid 0 with or without subordinate ids,
/// or here as an ordinary user because no user namespace could be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ids {
    RootWithSubids,
    RootOnly,
    Unprivileged,
}

/// `None`: the body already ran in a child and passed; return.
fn as_root(test: &str) -> Option<Ids> {
    match std::env::var(NS_ENV).as_deref() {
        Ok("subids") => return Some(Ids::RootWithSubids),
        Ok("root") => return Some(Ids::RootOnly),
        _ => {}
    }
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        return Some(Ids::RootWithSubids);
    }
    let works = |flags: &[&str]| {
        Command::new("unshare")
            .args(flags)
            .arg("true")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let (flags, tag): (&[&str], &str) = if works(&["--map-root-user", "--map-auto"]) {
        (&["--map-root-user", "--map-auto"], "subids")
    } else if works(&["--map-root-user"]) {
        (&["--map-root-user"], "root")
    } else {
        eprintln!("note: no user namespace; owners are this user's, not the manifests'");
        return Some(Ids::Unprivileged);
    };
    let out = Command::new("unshare")
        .args(flags)
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(NS_ENV, tag)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    eprintln!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "{test} failed under unshare {flags:?}"
    );
    assert!(
        stdout.contains("1 passed"),
        "{test} did not run under unshare"
    );
    None
}

#[derive(Default)]
struct MapStore(BTreeMap<String, Vec<u8>>);

impl compose_squashfs::PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let b = self.0.get(sha256).cloned().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("no payload {sha256}"))
        })?;
        Ok(Box::new(Cursor::new(b)))
    }
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

const DATA: &[u8] = b"fixture data\n";
const TOOL: &[u8] = b"#!/bin/sh\necho tool\n";
const LIB: &[u8] = b"\x7fELF\x02\x01\x01\x00squashfs-fixture";
const WALL: &[u8] = b"#!/bin/sh\necho wall\n";
const SYSUSERS: &[u8] = b"u fixture - \"Fixture user\"\n";
const TTY_GID: u32 = 5;

enum Item {
    Dir(String, u32),
    File(String, Vec<u8>, u32, u32),
    Link(String, String),
    Hard(String, String, Vec<u8>, u32),
}

/// Long enough to need a GNU long name in the payload tar.
fn long_path() -> String {
    format!("/usr/share/fixture/{}/{}", "d".repeat(60), "f".repeat(80))
}

/// Incompressible, so it spans many data blocks at any block size and
/// leaves a tail for a fragment.
fn big() -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..300_017)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn items() -> Vec<Item> {
    use Item::*;
    let s = |p: &str| p.to_string();
    vec![
        Dir(s("/usr/share/fixture"), 0o750),
        File(s("/usr/share/fixture/data"), DATA.to_vec(), 0o644, 0),
        File(s("/usr/bin/tool"), TOOL.to_vec(), 0o755, 0),
        Link(s("/usr/bin/tool-link"), s("tool")),
        File(s("/usr/lib/libfixture.so.1"), LIB.to_vec(), 0o755, 0),
        Hard(
            s("/usr/lib/libfixture-alias.so.1"),
            s("/usr/lib/libfixture.so.1"),
            LIB.to_vec(),
            0o755,
        ),
        File(s("/usr/bin/wall"), WALL.to_vec(), 0o2755, TTY_GID),
        File(
            s("/usr/lib/sysusers.d/fixture.conf"),
            SYSUSERS.to_vec(),
            0o644,
            0,
        ),
        Dir(s("/var/empty-dir"), 0o755),
        Dir(s("/root"), 0o700),
        File(s("/root/.profile"), b"PS1='# '\n".to_vec(), 0o600, 0),
        File(s("/usr/share/fixture/empty"), Vec::new(), 0o644, 0),
        File(s("/usr/share/fixture/big"), big(), 0o644, 0),
        File(
            s("/usr/share/fixture/with space.txt"),
            b"spaced\n".to_vec(),
            0o644,
            0,
        ),
        File(long_path(), b"long\n".to_vec(), 0o644, 0),
        Link(s("/usr/share/fixture/dangling"), s("/nonexistent/target")),
        Dir(s("/usr/share/ro"), 0o555),
        File(
            s("/usr/share/ro/inside"),
            b"under a read-only dir\n".to_vec(),
            0o444,
            0,
        ),
    ]
}

fn regular(path: &str, c: &[u8], mode: u32, gid: u32) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode,
        sha256: sha256_hex(c),
        size: c.len() as u64,
        uid: 0,
        gid,
        build_id: None,
    })
}

/// The payload by hand: pkg-payload's writer emits no hardlinks, and the
/// pair is one of the things this backend must carry into the image.
fn payload(items: &[Item]) -> Vec<u8> {
    let enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    let mut b = tar::Builder::new(enc);
    let header = |kind: tar::EntryType, mode: u32, size: u64| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_size(size);
        h.set_mtime(0);
        h
    };
    for item in items {
        match item {
            Item::Dir(p, mode) => {
                let mut h = header(tar::EntryType::Directory, *mode, 0);
                b.append_data(&mut h, &p[1..], std::io::empty()).unwrap();
            }
            Item::File(p, c, mode, _) => {
                let mut h = header(tar::EntryType::Regular, *mode, c.len() as u64);
                b.append_data(&mut h, &p[1..], c.as_slice()).unwrap();
            }
            Item::Link(p, target) => {
                let mut h = header(tar::EntryType::Symlink, 0o777, 0);
                b.append_link(&mut h, &p[1..], target).unwrap();
            }
            Item::Hard(p, target, _, mode) => {
                let mut h = header(tar::EntryType::Link, *mode, 0);
                b.append_link(&mut h, &p[1..], &target[1..]).unwrap();
            }
        }
    }
    b.into_inner().unwrap().finish().unwrap()
}

fn fixture() -> (RepoIndex, MapStore, Closure, pkg_sign::PublicKey) {
    let items = items();
    let files = items
        .iter()
        .map(|item| match item {
            Item::Dir(p, mode) => FileEntry::Directory(DirectoryEntry {
                path: p.clone(),
                mode: *mode,
                uid: 0,
                gid: 0,
            }),
            Item::File(p, c, mode, gid) => regular(p, c, *mode, *gid),
            Item::Link(p, target) => FileEntry::Symlink(SymlinkEntry {
                path: p.clone(),
                target: target.clone(),
                uid: 0,
                gid: 0,
            }),
            Item::Hard(p, _, c, mode) => regular(p, c, *mode, 0),
        })
        .collect();
    let bytes = payload(&items);
    let mut m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "fixture".into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files,
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    };
    // A fixed key: the signature lands in the image's package database, so a
    // fresh key per compose would make two composes differ by construction.
    let sk = pkg_sign::PrivateKey::from_bytes([7; 32]);
    let pk = sk.public_key();
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, &m).to_hex();
    let mut store = MapStore::default();
    store.0.insert(m.payload.sha256.clone(), bytes);
    let closure = Closure {
        install: vec![Selected::from_manifest(&m)],
        ..Closure::default()
    };
    (RepoIndex::from_manifests([m]), store, closure, pk)
}

/// One `unsquashfs -lln` row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    perms: String,
    uid: u32,
    gid: u32,
    time: String,
    target: Option<String>,
}

fn list(image: &Path) -> BTreeMap<String, Row> {
    let out = Command::new("unsquashfs")
        .args(["-lln", "-full", "-UTC"])
        .arg(image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut rows = BTreeMap::new();
    for line in String::from_utf8(out.stdout).unwrap().lines() {
        // Five fields, then the path, which may hold spaces, then an
        // optional " -> target".
        let w: Vec<&str> = line.split_whitespace().take(5).collect();
        let Some(at) = line.find(" squashfs-root") else {
            continue;
        };
        let rest = &line[at + " squashfs-root".len()..];
        let (path, target) = match rest.split_once(" -> ") {
            Some((p, t)) => (p, Some(t.to_string())),
            None => (rest, None),
        };
        let (uid, gid) = w[1].split_once('/').unwrap();
        rows.insert(
            if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            },
            Row {
                perms: w[0].to_string(),
                uid: uid.parse().unwrap(),
                gid: gid.parse().unwrap(),
                time: format!("{} {}", w[3], w[4]),
                target,
            },
        );
    }
    rows
}

fn superblock_time(image: &Path) -> String {
    let out = Command::new("unsquashfs")
        .arg("-mkfs-time")
        .arg(image)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn compose_fixture(
    dir: &Path,
    opts: SquashfsOptions,
) -> (PathBuf, compose_core::CompositionOutput) {
    let (repo, store, closure, pk) = fixture();
    let staging = dir.join("img.staging");
    std::fs::create_dir_all(&staging).unwrap();
    let c = open(&staging, &dir.join("img.squashfs"), opts, &repo, &store).unwrap();
    let out = compose(c, closure, TriggerMode::Prebake, &repo, &[pk]).expect("compose");
    (staging, out)
}

#[test]
fn the_image_carries_the_manifests_owners_modes_links_and_pinned_times() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let Some(ids) = as_root("the_image_carries_the_manifests_owners_modes_links_and_pinned_times")
    else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let (staging, out) = compose_fixture(t.path(), SquashfsOptions::default());
    assert_eq!(out.artifact, t.path().join("img.squashfs"));
    assert!(
        staging.join("usr/bin/tool").is_file(),
        "the staging tree is left in place"
    );

    let rows = list(&out.artifact);
    let epoch = "1970-01-01 00:00:01";
    assert_eq!(IMAGE_EPOCH_SECS, 1);
    assert_eq!(superblock_time(&out.artifact), "1");
    for (path, row) in &rows {
        assert_eq!(row.time, epoch, "{path} mtime");
    }
    let root = ids != Ids::Unprivileged;
    let row = |p: &str| {
        rows.get(p)
            .unwrap_or_else(|| panic!("{p} missing from {rows:#?}"))
    };
    assert_eq!(row("/").perms, "drwxr-xr-x");
    assert_eq!((row("/").uid, row("/").gid), (0, 0));
    assert_eq!(row("/usr/share/fixture").perms, "drwxr-x---");
    assert_eq!(row("/usr/share/fixture/data").perms, "-rw-r--r--");
    assert_eq!(row("/usr/bin/tool").perms, "-rwxr-xr-x");
    assert_eq!(row("/usr/bin/tool-link").perms, "lrwxrwxrwx");
    assert_eq!(row("/usr/bin/tool-link").target.as_deref(), Some("tool"));
    if root {
        for p in [
            "/usr/share/fixture/data",
            "/usr/bin/tool",
            "/usr/bin/tool-link",
        ] {
            assert_eq!((row(p).uid, row(p).gid), (0, 0), "{p} owner");
        }
    }
    match ids {
        Ids::RootWithSubids => {
            assert_eq!(row("/usr/bin/wall").perms, "-rwxr-sr-x");
            assert_eq!(
                (row("/usr/bin/wall").uid, row("/usr/bin/wall").gid),
                (0, TTY_GID)
            );
        }
        _ => {
            eprintln!(
                "skip setgid assertion: no subordinate id range, so gid {TTY_GID} cannot be given"
            );
            assert_ne!(
                row("/usr/bin/wall").perms,
                "-rwxr-sr-x",
                "set-id must be dropped, not kept on root"
            );
        }
    }

    let x = t.path().join("x");
    let st = Command::new("unsquashfs")
        .args(["-q", "-no-xattrs", "-d"])
        .arg(&x)
        .arg(&out.artifact)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let a = std::fs::metadata(x.join("usr/lib/libfixture.so.1")).unwrap();
    let b = std::fs::metadata(x.join("usr/lib/libfixture-alias.so.1")).unwrap();
    assert_eq!(
        a.ino(),
        b.ino(),
        "the hardlink pair is one inode in the image"
    );
    assert_eq!(a.nlink(), 2);
    assert_eq!(
        std::fs::read(x.join("usr/share/fixture/data")).unwrap(),
        DATA
    );

    assert!(
        rows.keys().any(|k| k.starts_with("/var/lib/pkg/")),
        "the package database is inside the image"
    );
    let x_state = x.join(compose_core::STATE_DIR);
    let state = pkg_state::open_readonly(&x_state).expect("the image database opens");
    assert!(state.list().any(|(_, m)| m.package.name == "fixture"));

    // The fixture carries no systemd-sysusers to run, so realization is the
    // live test's (pkg-cli tests/compose_squashfs.rs); dispatch is ours.
    let rules: Vec<&str> = out
        .triggers
        .results
        .iter()
        .map(|r| r.rule_name.as_str())
        .collect();
    assert!(
        rules.contains(&"systemd-sysusers"),
        "prebake must dispatch sysusers: {rules:?}"
    );
    assert!(
        rules.contains(&"ldconfig"),
        "prebake must dispatch ldconfig: {rules:?}"
    );
}

fn setfattr(path: &Path) -> bool {
    Command::new("setfattr")
        .args(["-n", "user.compose-squashfs-test", "-v", "host"])
        .arg(path)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Drives the four methods by hand so a host xattr can be put on a staged
/// file between prebake and finalize, where compose() offers no seam.
fn compose_by_hand(dir: &Path, opts: SquashfsOptions, xattr: bool) -> Vec<u8> {
    let (repo, store, closure, _) = fixture();
    let staging = dir.join("some.staging");
    std::fs::create_dir_all(&staging).unwrap();
    let out = dir.join("elsewhere/img.squashfs");
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let mut c = open(&staging, &out, opts, &repo, &store).unwrap();
    c.write_files(&closure).unwrap();
    c.apply_drops(&closure).unwrap();
    c.run_triggers(TriggerMode::Prebake).unwrap();
    if xattr && !setfattr(&staging.join("usr/bin/tool")) {
        eprintln!("note: this filesystem takes no user xattrs; the xattr leg is not exercised");
    }
    let artifact = c.finalize().unwrap().artifact;
    assert_eq!(artifact, out);
    std::fs::read(artifact).unwrap()
}

#[test]
fn two_composes_are_byte_identical_for_every_compression() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    if as_root("two_composes_are_byte_identical_for_every_compression").is_none() {
        return;
    }
    let compressions = [
        Compression::Gzip { level: None },
        Compression::Gzip { level: Some(1) },
        Compression::Xz,
        Compression::Zstd { level: Some(3) },
        Compression::Lz4,
        Compression::Lzo { level: Some(9) },
    ];
    let first: Vec<(Compression, Vec<u8>)> = compressions
        .iter()
        .map(|&c| {
            let t = tempfile::tempdir().unwrap();
            let opts = SquashfsOptions {
                compression: c,
                block_size: 64 * 1024,
            };
            (c, compose_by_hand(t.path(), opts, false))
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut digests = std::collections::BTreeSet::new();
    for (c, a) in first {
        let t = tempfile::tempdir().unwrap();
        let deeper = t.path().join("a/b/c");
        let opts = SquashfsOptions {
            compression: c,
            block_size: 64 * 1024,
        };
        let b = compose_by_hand(&deeper, opts, true);
        assert_eq!(sha256_hex(&a), sha256_hex(&b), "{c:?}");
        digests.insert(sha256_hex(&a));
    }
    assert_eq!(
        digests.len(),
        compressions.len(),
        "each compression yields its own image"
    );
}

#[test]
fn online_triggers_are_a_no_op_for_an_offline_backend() {
    let (repo, store, _, _) = fixture();
    let t = tempfile::tempdir().unwrap();
    let mut c = open(
        t.path(),
        &t.path().with_extension("squashfs"),
        SquashfsOptions::default(),
        &repo,
        &store,
    )
    .unwrap();
    assert!(
        c.run_triggers(TriggerMode::Online)
            .unwrap()
            .results
            .is_empty()
    );
}

#[test]
fn a_missing_payload_fails_write_files() {
    let (repo, _, closure, _) = fixture();
    let t = tempfile::tempdir().unwrap();
    let empty = MapStore::default();
    let mut c = open(
        t.path(),
        &t.path().with_extension("squashfs"),
        SquashfsOptions::default(),
        &repo,
        &empty,
    )
    .unwrap();
    let e = c.write_files(&closure).unwrap_err();
    assert!(
        matches!(e, compose_core::Error::PayloadStore { .. }),
        "{e:?}"
    );
}

#[test]
fn a_special_file_in_staging_fails_the_trigger_walk() {
    let (repo, store, _, _) = fixture();
    let t = tempfile::tempdir().unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(t.path().join("p"))
            .status()
            .unwrap()
            .success()
    );
    let mut c = open(
        t.path(),
        &t.path().with_extension("squashfs"),
        SquashfsOptions::default(),
        &repo,
        &store,
    )
    .unwrap();
    match c.run_triggers(TriggerMode::Prebake) {
        Err(compose_core::Error::Staged { path, .. }) => assert_eq!(path, t.path().join("p")),
        other => panic!("expected Staged, got {other:?}"),
    }
}

#[test]
fn a_finalize_failure_reaches_the_pipeline_as_a_backend_error() {
    let (repo, store, _, _) = fixture();
    let t = tempfile::tempdir().unwrap();
    let staging = t.path().join("s");
    std::fs::create_dir_all(&staging).unwrap();
    let out = t.path().join("o.squashfs");
    std::fs::create_dir(&out).unwrap();
    let c = open(&staging, &out, SquashfsOptions::default(), &repo, &store).unwrap();
    match c.finalize() {
        Err(compose_core::Error::Backend(b)) => {
            assert!(b.to_string().contains("compose-squashfs"), "{b}")
        }
        other => panic!("expected Backend, got {other:?}"),
    }
}

/// Every staged path, keyed `/`-rooted: kind, mode, owner, size and either
/// the content digest or the link target.
fn tree(root: &Path) -> BTreeMap<String, String> {
    fn rec(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            let rel = format!("/{}", p.strip_prefix(root).unwrap().display());
            let what = if m.file_type().is_symlink() {
                format!("link {}", std::fs::read_link(&p).unwrap().display())
            } else if m.is_dir() {
                rec(root, &p, out);
                "dir".to_string()
            } else {
                format!(
                    "file {} {}",
                    m.len(),
                    sha256_hex(&std::fs::read(&p).unwrap())
                )
            };
            let mode = if m.file_type().is_symlink() {
                0
            } else {
                m.mode() & 0o7777
            };
            out.insert(
                rel,
                format!(
                    "{what} {mode:o} {}:{} nlink={}",
                    m.uid(),
                    m.gid(),
                    m.nlink()
                ),
            );
        }
    }
    let mut out = BTreeMap::new();
    rec(root, root, &mut out);
    out
}

/// What went in is what comes out: every path the staged tree holds, with
/// its kind, mode, owner, bytes and link count, at the smallest and largest
/// block sizes. Catches anything mksquashfs drops or rewrites -- an empty
/// directory, a zero-length file, a long name, a name with a space, a file
/// beneath a read-only directory, a dangling symlink.
#[test]
fn the_image_round_trips_the_staged_tree_at_every_block_size_edge() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    if as_root("the_image_round_trips_the_staged_tree_at_every_block_size_edge").is_none() {
        return;
    }
    for kib in [4u32, 1024] {
        let t = tempfile::tempdir().unwrap();
        let opts = SquashfsOptions {
            compression: Compression::Zstd { level: Some(1) },
            block_size: kib * 1024,
        };
        let (staging, out) = compose_fixture(t.path(), opts);
        let x = t.path().join("x");
        let st = Command::new("unsquashfs")
            .args(["-q", "-d"])
            .arg(&x)
            .arg(&out.artifact)
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "{}",
            String::from_utf8_lossy(&st.stderr)
        );

        let (want, got) = (tree(&staging), tree(&x));
        let only = |a: &BTreeMap<String, String>, b: &BTreeMap<String, String>| {
            a.keys()
                .filter(|k| !b.contains_key(*k))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            only(&want, &got),
            Vec::<String>::new(),
            "{kib} KiB: staged but not in the image"
        );
        assert_eq!(
            only(&got, &want),
            Vec::<String>::new(),
            "{kib} KiB: in the image but never staged"
        );
        for (k, v) in &want {
            assert_eq!(&got[k], v, "{kib} KiB: {k}");
        }
        for p in [
            "/var/empty-dir",
            "/usr/share/fixture/empty",
            "/usr/share/fixture/big",
            "/usr/share/ro/inside",
        ] {
            assert!(want.contains_key(p), "fixture lost {p}");
        }
        assert!(want.contains_key(&long_path()));
        for e in walkdir_mtimes(&x) {
            assert_eq!(
                e.1,
                IMAGE_EPOCH_SECS as i64,
                "{kib} KiB: {} mtime",
                e.0.display()
            );
        }
    }
}

fn walkdir_mtimes(root: &Path) -> Vec<(PathBuf, i64)> {
    let mut out = vec![(root.to_path_buf(), std::fs::metadata(root).unwrap().mtime())];
    for e in std::fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        let m = std::fs::symlink_metadata(&p).unwrap();
        if m.is_dir() {
            out.extend(walkdir_mtimes(&p));
        } else {
            out.push((p, m.mtime()));
        }
    }
    out
}
