use std::io::Read;
use std::path::PathBuf;

use pkg_install::PayloadStore;

pub struct FilesystemStore {
    pub dir: PathBuf,
}

impl PayloadStore for FilesystemStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let path = self.dir.join(format!("{}.pkg-data", sha256));
        Ok(Box::new(std::fs::File::open(path)?))
    }
}
