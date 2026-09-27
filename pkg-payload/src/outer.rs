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
        (self.hasher.finalize().into(), self.count, self.overflow_count)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_bytes_through_and_counts_them() {
        let data: Vec<u8> = (0..10).collect();
        let mut h = OuterHasher::new(&data[..], 10);
        let mut out = [0u8; 10];
        h.read_exact(&mut out).unwrap();
        assert_eq!(out.to_vec(), data);
        let (digest, count, overflow) = h.finalize();
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&data)));
        assert_eq!((count, overflow), (10, None));
    }
}
