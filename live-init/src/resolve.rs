//! Turning a PARTUUID into a device node, waiting for it to show up.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::gpt;

/// How often to rescan while waiting. Short enough that a stick appearing
/// early is not paid for in idle seconds, long enough not to spin.
const POLL: Duration = Duration::from_millis(250);

/// Find the device node holding the partition with `partuuid`.
///
/// Returns `Ok(None)` when the scan completed and nothing matched, which the
/// caller distinguishes from an I/O failure so it can keep waiting.
pub fn find(sys_block: &Path, dev: &Path, partuuid: &str) -> std::io::Result<Option<PathBuf>> {
    let want = partuuid.to_ascii_lowercase();
    for disk in gpt::block_devices(sys_block, dev)? {
        let mut f = match std::fs::File::open(&disk) {
            Ok(f) => f,
            // A device node the kernel listed but that cannot be opened (no
            // medium in a card reader, for one) is not an error worth ending
            // the scan over -- the disk we want may be the next one.
            Err(_) => continue,
        };
        let parts = match gpt::read_partitions(&mut f) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if let Some(p) = parts.iter().find(|p| p.partuuid == want) {
            return Ok(Some(gpt::partition_node(&disk, p.index)));
        }
    }
    Ok(None)
}

/// [`find`], retried until `timeout` elapses.
///
/// USB enumeration is asynchronous: the disk that carries the root often does
/// not exist yet when init starts. This is the initramfs equivalent of the
/// `rootwait` a bare kernel needs, and the reason it needs to be a loop rather
/// than a single scan.
pub fn wait_for(
    sys_block: &Path,
    dev: &Path,
    partuuid: &str,
    timeout: Duration,
) -> std::io::Result<Option<PathBuf>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(node) = find(sys_block, dev, partuuid)? {
            return Ok(Some(node));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A fake devtmpfs + sysfs pair: `sys/<name>/` for each disk, and a
    /// backing file per disk under `dev/`.
    struct Fake {
        dir: tempfile::TempDir,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                dir: tempfile::tempdir().unwrap(),
            }
        }
        fn sys(&self) -> PathBuf {
            self.dir.path().join("sys")
        }
        fn dev(&self) -> PathBuf {
            self.dir.path().join("dev")
        }
        /// Add a disk carrying a GPT with `guids` as its partition GUIDs.
        fn disk(&self, name: &str, guids: &[[u8; 16]]) {
            std::fs::create_dir_all(self.sys().join(name)).unwrap();
            std::fs::create_dir_all(self.dev()).unwrap();
            let mut img = vec![0u8; (gpt::SECTOR * 34) as usize];
            let h = gpt::SECTOR as usize;
            img[h..h + 8].copy_from_slice(b"EFI PART");
            img[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
            img[h + 80..h + 84].copy_from_slice(&(guids.len() as u32).to_le_bytes());
            img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
            for (i, g) in guids.iter().enumerate() {
                let at = (2 * gpt::SECTOR) as usize + i * 128;
                img[at..at + 16].copy_from_slice(&[0xff; 16]);
                img[at + 16..at + 32].copy_from_slice(g);
            }
            let mut f = std::fs::File::create(self.dev().join(name)).unwrap();
            f.write_all(&img).unwrap();
        }
        /// A disk node listed in sysfs with no GPT on it.
        fn blank_disk(&self, name: &str) {
            std::fs::create_dir_all(self.sys().join(name)).unwrap();
            std::fs::create_dir_all(self.dev()).unwrap();
            std::fs::write(self.dev().join(name), vec![0u8; (gpt::SECTOR * 34) as usize]).unwrap();
        }
    }

    const A: [u8; 16] = [0xaa; 16];
    const B: [u8; 16] = [0xbb; 16];

    #[test]
    fn a_partuuid_resolves_to_its_numbered_node() {
        let f = Fake::new();
        f.disk("sda", &[A, B]);
        let want = gpt::format_guid(&B);
        let got = find(&f.sys(), &f.dev(), &want).unwrap();
        assert_eq!(got, Some(f.dev().join("sda2")));
    }

    #[test]
    fn an_unknown_partuuid_is_none_not_an_error() {
        let f = Fake::new();
        f.disk("sda", &[A]);
        assert_eq!(find(&f.sys(), &f.dev(), &gpt::format_guid(&B)).unwrap(), None);
    }

    /// The disk holding the root is not necessarily the first one scanned,
    /// and a blank disk earlier in the list must not end the search.
    #[test]
    fn a_disk_with_no_gpt_does_not_stop_the_scan() {
        let f = Fake::new();
        f.blank_disk("sda");
        f.disk("sdb", &[A]);
        let got = find(&f.sys(), &f.dev(), &gpt::format_guid(&A)).unwrap();
        assert_eq!(got, Some(f.dev().join("sdb1")));
    }

    #[test]
    fn matching_is_case_insensitive_on_both_sides() {
        let f = Fake::new();
        f.disk("sda", &[A]);
        let upper = gpt::format_guid(&A).to_ascii_uppercase();
        assert!(find(&f.sys(), &f.dev(), &upper).unwrap().is_some());
    }

    #[test]
    fn waiting_gives_up_at_the_timeout_rather_than_hanging() {
        let f = Fake::new();
        f.disk("sda", &[A]);
        let start = Instant::now();
        let got = wait_for(
            &f.sys(),
            &f.dev(),
            &gpt::format_guid(&B),
            Duration::from_millis(600),
        )
        .unwrap();
        assert_eq!(got, None);
        assert!(start.elapsed() >= Duration::from_millis(600));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn waiting_returns_as_soon_as_the_partition_appears() {
        let f = Fake::new();
        f.disk("sda", &[A]);
        let start = Instant::now();
        let got = wait_for(
            &f.sys(),
            &f.dev(),
            &gpt::format_guid(&A),
            Duration::from_secs(30),
        )
        .unwrap();
        assert!(got.is_some());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
