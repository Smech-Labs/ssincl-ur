use std::io::{self, Read};

use sha2::{Digest, Sha256};

pub struct OuterHasher<R: Read> {
    inner: R,
    hasher: Sha256,
    count: u64,
    max: u64,
    overflow_count: Option<u64>,
}

impl<R: Read> OuterHasher<R> {
    pub fn new(inner: R, max: u64) -> Self {
        Self { inner, hasher: Sha256::new(), count: 0, max, overflow_count: None }
    }

    /// Digest, total bytes counted, and -- if the cap was tripped --
    /// the byte count observed at the moment of refusal (always
    /// `> max`, a truthful lower bound on the real size). The typed
    /// `Some` is the canonical overflow signal; the reader checks it
    /// rather than string-matching the io::Error.
    pub fn finalize(self) -> ([u8; 32], u64, Option<u64>) {
        let digest = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        (out, self.count, self.overflow_count)
    }
}

impl<R: Read> Read for OuterHasher<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let new_count = self.count.saturating_add(n as u64);
        if new_count > self.max {
            self.overflow_count = Some(new_count);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "payload exceeds declared compressed size",
            ));
        }
        self.count = new_count;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}
