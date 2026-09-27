use std::io::{self, Read};

use sha2::{Digest, Sha256};

/// Hashes and counts the payload bytes that pass through. The size cap is
/// a `Take` outside it, so a broken hasher cannot read unbounded input.
pub struct OuterHasher<R: Read> {
    inner: R,
    hasher: Sha256,
    count: u64,
}

impl<R: Read> OuterHasher<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, hasher: Sha256::new(), count: 0 }
    }

    pub fn finalize(self) -> ([u8; 32], u64) {
        (self.hasher.finalize().into(), self.count)
    }
}

impl<R: Read> Read for OuterHasher<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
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
        let mut h = OuterHasher::new(&data[..]);
        let mut out = [0u8; 10];
        h.read_exact(&mut out).unwrap();
        assert_eq!(out.to_vec(), data);
        let (digest, count) = h.finalize();
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&data)));
        assert_eq!(count, 10);
    }
}
