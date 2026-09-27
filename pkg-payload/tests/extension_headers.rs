// GNU long-name/long-link and PAX members, read by pkg-payload itself
// and capped before any body byte is read; and the decoded-stream budget.

mod common;

use std::io::Write;
use std::time::{Duration, Instant};

use common::{directory, finalize_outer, make_manifest, regular, symlink};
use pkg_format::Manifest;
use pkg_payload::{Error, open};
use tar::{EntryType, Header};
use tempfile::tempdir;

fn zst(tar_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = zstd::stream::write::Encoder::new(&mut out, 1).unwrap();
    enc.write_all(tar_bytes).unwrap();
    enc.finish().unwrap();
    out
}

fn header(path: &str, entry_type: EntryType, size: u64) -> Header {
    let mut h = Header::new_ustar();
    h.set_path(path).unwrap();
    h.set_entry_type(entry_type);
    h.set_mode(0o644);
    h.set_size(size);
    h.set_mtime(0);
    h.set_cksum();
    h
}

// A GNU long-name member whose header claims `claimed` bytes, followed
// by `present` zero bytes of body: the shape of the decompression bomb.
fn long_name_bomb(entry_type: EntryType, claimed: u64, present: usize) -> Vec<u8> {
    let mut h = Header::new_gnu();
    h.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
    h.set_entry_type(entry_type);
    h.set_mode(0o644);
    h.set_size(claimed);
    h.set_cksum();
    let mut tar = h.as_bytes().to_vec();
    tar.resize(tar.len() + present, 0);
    tar
}

fn manifest_for(files: Vec<pkg_format::FileEntry>, payload: &[u8]) -> Manifest {
    let mut m = make_manifest(files);
    finalize_outer(&mut m, payload);
    m
}

fn assert_fast_rejection(payload: &[u8], manifest: &Manifest, check: impl Fn(&Error)) {
    let start = Instant::now();
    let err = open(payload, manifest).verify_only().unwrap_err();
    check(&err);
    let dest = tempdir().unwrap();
    let err = open(payload, manifest).extract_to(dest.path()).unwrap_err();
    check(&err);
    assert!(start.elapsed() < Duration::from_secs(5), "rejection read the body");
    assert_eq!(non_dirs(dest.path()), 0, "nothing but directories left behind");
}

fn non_dirs(p: &std::path::Path) -> usize {
    std::fs::read_dir(p)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() { non_dirs(&e.path()) } else { 1 }
        })
        .sum()
}

#[test]
fn gnu_long_name_claiming_a_gib_is_refused_before_reading() {
    let payload = zst(&long_name_bomb(EntryType::GNULongName, 1 << 30, 64 << 20));
    let manifest = manifest_for(vec![regular("/a", 0o644, b"x")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(
            matches!(e, Error::OversizedTarMetadata { size, max: 4096, .. } if *size == 1 << 30),
            "{e:?}"
        )
    });
}

#[test]
fn gnu_long_link_over_the_cap_is_refused() {
    let payload = zst(&long_name_bomb(EntryType::GNULongLink, 4097, 4608));
    let manifest = manifest_for(vec![regular("/a", 0o644, b"x")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::OversizedTarMetadata { size: 4097, .. }), "{e:?}")
    });
}

#[test]
fn pax_body_over_the_cap_is_refused() {
    let mut tar = header("PaxHeaders/a", EntryType::XHeader, 1 << 30).as_bytes().to_vec();
    tar.resize(tar.len() + (1 << 20), 0);
    let payload = zst(&tar);
    let manifest = manifest_for(vec![regular("/a", 0o644, b"x")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::OversizedTarMetadata { kind: "PAX", .. }), "{e:?}")
    });
}

fn pax_payload(pax: &[(&str, &[u8])], h: Header, body: &[u8]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    b.append_pax_extensions(pax.iter().copied()).unwrap();
    b.append(&h, body).unwrap();
    zst(&b.into_inner().unwrap())
}

#[test]
fn pax_path_and_linkpath_are_honoured() {
    // GNU tar --format=pax (bootstrap convert-rpm.sh) carries long names
    // this way, with a truncated name in the ustar header.
    let long_dir = "usr/include/c++/15.2.0/ext/pb_ds/detail/binary_heap_/a_component_long_enough_to_push_past_the_ustar_name_field";
    let file = format!("{long_dir}/file.hpp");
    let target = format!("../../../../{long_dir}/other_long_target_name.hpp");
    assert!(file.len() > 100 && target.len() > 100);

    let mut b = tar::Builder::new(Vec::new());
    b.append_pax_extensions([("path", file.as_bytes())]).unwrap();
    b.append(&header("truncated-a", EntryType::Regular, 5), &b"hello"[..]).unwrap();
    b.append_pax_extensions([("path", b"usr/link".as_slice()), ("linkpath", target.as_bytes())])
        .unwrap();
    let mut h = header("truncated-b", EntryType::Symlink, 0);
    h.set_link_name("short").unwrap();
    h.set_cksum();
    b.append(&h, std::io::empty()).unwrap();
    let payload = zst(&b.into_inner().unwrap());

    let manifest = manifest_for(
        vec![regular(&format!("/{file}"), 0o644, b"hello"), symlink("/usr/link", &target)],
        &payload,
    );
    open(&payload[..], &manifest).verify_only().unwrap();
    let dest = tempdir().unwrap();
    open(&payload[..], &manifest).extract_to(dest.path()).unwrap();
    assert_eq!(std::fs::read(dest.path().join(&file)).unwrap(), b"hello");
    assert_eq!(
        std::fs::read_link(dest.path().join("usr/link")).unwrap().to_str().unwrap(),
        target
    );
}

#[test]
fn pax_size_that_disagrees_with_the_header_is_refused() {
    let payload = pax_payload(&[("size", b"4")], header("a", EntryType::Regular, 5), b"hello");
    let manifest = manifest_for(vec![regular("/a", 0o644, b"hello")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::MalformedTarMetadata(_)), "{e:?}")
    });
}

#[test]
fn pax_size_that_agrees_is_accepted() {
    let payload = pax_payload(&[("size", b"5")], header("a", EntryType::Regular, 5), b"hello");
    let manifest = manifest_for(vec![regular("/a", 0o644, b"hello")], &payload);
    open(&payload[..], &manifest).verify_only().unwrap();
}

#[test]
fn pax_global_header_is_refused() {
    let mut b = tar::Builder::new(Vec::new());
    let body = b"11 path=a\n";
    b.append(&header("g", EntryType::XGlobalHeader, body.len() as u64), &body[..]).unwrap();
    b.append(&header("a", EntryType::Regular, 5), &b"hello"[..]).unwrap();
    let payload = zst(&b.into_inner().unwrap());
    let manifest = manifest_for(vec![regular("/a", 0o644, b"hello")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::MalformedTarMetadata(_)), "{e:?}")
    });
}

#[test]
fn two_long_names_for_one_member_are_refused() {
    let mut b = tar::Builder::new(Vec::new());
    for _ in 0..2 {
        let mut h = Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
        h.set_entry_type(EntryType::GNULongName);
        h.set_size(2);
        h.set_cksum();
        b.append(&h, &b"a\0"[..]).unwrap();
    }
    b.append(&header("a", EntryType::Regular, 5), &b"hello"[..]).unwrap();
    let payload = zst(&b.into_inner().unwrap());
    let manifest = manifest_for(vec![regular("/a", 0o644, b"hello")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::MalformedTarMetadata(_)), "{e:?}")
    });
}

#[test]
fn trailing_extension_header_with_no_member_is_refused() {
    let mut b = tar::Builder::new(Vec::new());
    b.append(&header("a", EntryType::Regular, 5), &b"hello"[..]).unwrap();
    b.append_pax_extensions([("path", b"b".as_slice())]).unwrap();
    let payload = zst(&b.into_inner().unwrap());
    let manifest = manifest_for(vec![regular("/a", 0o644, b"hello")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::MalformedTarMetadata(_)), "{e:?}")
    });
}

fn unused_body(path: &str, entry_type: EntryType, size: usize) -> Vec<u8> {
    let mut h = header(path, entry_type, size as u64);
    if entry_type == EntryType::Symlink {
        h.set_link_name("t").unwrap();
        h.set_cksum();
    }
    let mut tar = h.as_bytes().to_vec();
    tar.resize(tar.len() + size, 0);
    tar
}

#[test]
fn directory_with_a_huge_body_exceeds_the_decoded_budget() {
    let payload = zst(&unused_body("d", EntryType::Directory, 64 << 20));
    let manifest = manifest_for(vec![directory("/d", 0o755)], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::DecompressedSizeExceeded { .. }), "{e:?}")
    });
}

#[test]
fn symlink_with_a_huge_body_exceeds_the_decoded_budget() {
    let payload = zst(&unused_body("l", EntryType::Symlink, 64 << 20));
    let manifest = manifest_for(vec![symlink("/l", "t")], &payload);
    assert_fast_rejection(&payload, &manifest, |e| {
        assert!(matches!(e, Error::DecompressedSizeExceeded { .. }), "{e:?}")
    });
}

#[test]
fn directory_body_within_the_framing_slack_is_skipped() {
    let payload = zst(&unused_body("d", EntryType::Directory, 4096));
    let manifest = manifest_for(vec![directory("/d", 0o755)], &payload);
    open(&payload[..], &manifest).verify_only().unwrap();
}

#[test]
fn extension_bodies_exactly_at_their_caps_are_read() {
    // Long name of 4095 bytes plus its NUL, and a PAX body of exactly
    // 16 KiB: "16384 comment=<16369 bytes>\n".
    let name = format!("a{}", "/b".repeat(2047));
    assert_eq!(name.len() + 1, 4096);
    let mut b = tar::Builder::new(Vec::new());
    let mut h = Header::new_gnu();
    h.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
    h.set_entry_type(EntryType::GNULongName);
    h.set_size(4096);
    h.set_cksum();
    let mut body = name.as_bytes().to_vec();
    body.push(0);
    b.append(&h, &body[..]).unwrap();
    let pad = vec![b'x'; 16369];
    b.append_pax_extensions([("comment", pad.as_slice())]).unwrap();
    b.append(&header("truncated", EntryType::Regular, 5), &b"hello"[..]).unwrap();
    let tar = b.into_inner().unwrap();
    assert_eq!(&tar[1024 + 4096..1024 + 4096 + 6], b"16384 ");
    let payload = zst(&tar);
    let manifest = manifest_for(vec![regular(&format!("/{name}"), 0o644, b"hello")], &payload);
    open(&payload[..], &manifest).verify_only().unwrap();
}
