//! A manifest's owner is applied, or its set-id bits are not.

use std::os::unix::fs::MetadataExt;

use pkg_format::{FileEntry, RegularFile};
use sha2::{Digest, Sha256};

// util-linux ships wall and write setgid tty; without the chown they landed
// setgid root.
#[test]
fn a_setgid_file_never_keeps_the_bit_without_its_group() {
    let content = b"\x7fELF-ish";
    let staging = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(staging.path().join("usr/bin")).unwrap();
    std::fs::write(staging.path().join("usr/bin/write"), content).unwrap();
    let mut m = pkg_format::parse(include_bytes!(
        "../../test-corpus/manifests/happy/01-minimal.toml"
    ))
    .unwrap();
    m.files = vec![FileEntry::Regular(RegularFile {
        path: "/usr/bin/write".into(),
        mode: 0o2755,
        sha256: hex::encode(Sha256::digest(content)),
        size: content.len() as u64,
        uid: 0,
        gid: 5,
        build_id: None,
    })];
    let mut buf = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut buf).unwrap();
    m.payload.size = buf.len() as u64;
    m.payload.sha256 = hex::encode(Sha256::digest(&buf));
    let dest = tempfile::tempdir().unwrap();
    pkg_payload::open(&buf[..], &m).extract_to(dest.path()).unwrap();
    let md = std::fs::metadata(dest.path().join("usr/bin/write")).unwrap();
    assert!(
        md.gid() == 5 || md.mode() & 0o6000 == 0,
        "setgid kept on gid {} instead of the manifest's gid 5",
        md.gid()
    );
    assert_eq!(md.mode() & 0o777, 0o755);
}
