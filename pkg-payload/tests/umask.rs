// umask is process-wide, so this binary holds exactly one test.

mod common;

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{directory, finalize_outer, make_manifest, populate_staging, regular};
use pkg_payload::{open, write_payload};
use tempfile::tempdir;

/// Records the mode of every staging tmp under `dest` each time the
/// payload is read, so the tmp is seen while it is still being written.
struct TmpWatcher<'a> {
    inner: &'a [u8],
    dest: PathBuf,
    seen: Vec<u32>,
}

fn tmp_modes(dir: &Path, out: &mut Vec<u32>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let md = e.metadata().unwrap();
        if md.is_dir() {
            tmp_modes(&e.path(), out);
        } else if e.file_name().to_string_lossy().contains(".pkg-payload-tmp.") {
            out.push(md.permissions().mode() & 0o7777);
        }
    }
}

impl Read for TmpWatcher<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tmp_modes(&self.dest, &mut self.seen);
        let n = buf.len().min(self.inner.len()).min(4096);
        buf[..n].copy_from_slice(&self.inner[..n]);
        self.inner = &self.inner[n..];
        Ok(n)
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn staging_modes_do_not_follow_a_permissive_umask() {
    // Incompressible, so the payload is still being read while the tmp
    // is open.
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let big: Vec<u8> = (0..2 << 20)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/usr/lib/impl/deep/big", &big)]);
    let mut manifest = make_manifest(vec![
        directory("/usr", 0o755),
        regular("/usr/lib/impl/deep/big", 0o4755, &big),
    ]);
    let mut buf = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let old = unsafe { libc::umask(0) };
    let dest = tempdir().unwrap();
    let mut watcher = TmpWatcher { inner: &buf, dest: dest.path().to_path_buf(), seen: vec![] };
    let res = open(&mut watcher, &manifest).extract_to(dest.path());
    unsafe { libc::umask(old) };
    res.unwrap();

    assert!(watcher.seen.contains(&0o600), "never caught the tmp mid-write");
    let writable: Vec<_> = watcher.seen.iter().filter(|m| *m & 0o022 != 0).collect();
    assert!(writable.is_empty(), "group/other-writable tmp modes: {writable:?}");
    assert_eq!(mode(&dest.path().join("usr/lib/impl/deep/big")), 0o4755);
    assert_eq!(mode(&dest.path().join("usr")), 0o755);
    for implicit in ["usr/lib", "usr/lib/impl", "usr/lib/impl/deep"] {
        assert_eq!(mode(&dest.path().join(implicit)), 0o755, "{implicit}");
    }
}
