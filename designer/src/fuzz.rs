//! The parsers designer runs on untrusted bytes, for the test-fuzz
//! harnesses: the source-scan archive walk, rust_plan's tarball unpack and
//! the Cargo.lock checksum read. Same code paths, small caps per input.

use std::collections::BTreeMap;
use std::path::Path;

const ENTRIES: usize = 4096;
const FILE_CAP: usize = 64 << 10;

/// The archive walk the license and malware scans run on a source
/// tarball. `work` holds the input file and any xz spill; the caller
/// owns it. Every body handed to the sink is within the read cap.
pub fn walk_archive(bytes: &[u8], work: &Path) -> Result<usize, crate::Error> {
    std::fs::create_dir_all(work)?;
    let input = work.join("input");
    std::fs::write(&input, bytes)?;
    let limits = crate::source_scan::WalkLimits { xz_bytes: 16 << 20, entries: ENTRIES };
    let mut sink = |label: String, _meta, body: Vec<u8>| {
        assert!(!label.is_empty(), "the walk handed over an empty label");
        assert!(body.len() <= FILE_CAP, "{label}: read {} bytes past the cap", body.len());
        Ok(())
    };
    let n = crate::source_scan::walk_archive(&input, work, &|_| FILE_CAP, limits, &mut sink);
    if let Ok(n) = n {
        assert!(n <= ENTRIES);
    }
    n
}

/// rust_plan's unpack of a release tarball into `dir`/dest, which must
/// not exist yet and is removed on return. Panics if anything lands
/// beside dest.
pub fn untar(bytes: &[u8], dir: &Path) -> Result<(), String> {
    let scratch = crate::app_stage::Scratch::create(dir)?;
    let dest = scratch.path().join("dest");
    std::fs::create_dir(&dest).map_err(|e| e.to_string())?;
    let limits = crate::app_stage::Limits { bytes: 16 << 20, entries: ENTRIES as u64 };
    let r = crate::app_stage::untar(bytes, &dest, limits);
    let beside: Vec<_> = std::fs::read_dir(scratch.path())
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(beside, ["dest"], "untar wrote outside dest");
    r
}

/// The `.crate` checksums rust_plan reads out of a Cargo.lock, keyed
/// `"<name> <version>"`.
pub fn parse_lock_checksums(text: &str) -> Result<BTreeMap<String, String>, crate::Error> {
    crate::rust_lock::parse_lock_checksums(text)
}
