//! The archive walk the license and malware gates run on every source
//! tarball before a build: container sniffing, gzip/bzip2/zstd/xz/zip
//! decoding and tar headers, all attacker-chosen bytes from upstream.
//! Every body the walk hands on must be within its read cap.

#[test]
fn walk_archive() {
    let work = std::env::temp_dir().join(format!("designer-fuzz-walk-{}", std::process::id()));
    bolero::check!().for_each(|input: &[u8]| {
        let _ = designer::fuzz::walk_archive(input, &work);
    });
    let _ = std::fs::remove_dir_all(&work);
}
