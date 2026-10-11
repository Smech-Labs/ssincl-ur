//! Trigger output is kept as its last `OUTPUT_CAP` bytes per stream: a
//! trigger stuck in a verbose loop must not grow `pkg` without bound after
//! commit, and every consumer shows a tail.

use std::io::Write;
use std::sync::{Arc, Mutex};

pub(crate) const OUTPUT_CAP: usize = 1 << 20;

/// A shared, cloneable sink. Writes always succeed, so the drainer keeps
/// reading and the child never blocks on a full pipe.
#[derive(Clone, Default)]
pub(crate) struct Tail(Arc<Mutex<Vec<u8>>>);

impl Tail {
    pub(crate) fn push(&self, data: &[u8]) {
        if let Ok(mut b) = self.0.lock() {
            b.extend_from_slice(data);
            // Trim at twice the cap so the copy is amortized.
            if b.len() > 2 * OUTPUT_CAP {
                let cut = b.len() - OUTPUT_CAP;
                b.drain(..cut);
            }
        }
    }

    pub(crate) fn take(&self) -> Vec<u8> {
        let Ok(mut b) = self.0.lock() else {
            return Vec::new();
        };
        let mut v = std::mem::take(&mut *b);
        if v.len() > OUTPUT_CAP {
            v.drain(..v.len() - OUTPUT_CAP);
        }
        v
    }
}

impl Write for Tail {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.push(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_the_last_cap_bytes() {
        let t = Tail::default();
        for i in 0..(3 * OUTPUT_CAP / 1000) {
            t.push(format!("{i:0999}\n").as_bytes());
        }
        assert!(t.0.lock().unwrap().len() <= 2 * OUTPUT_CAP);
        let out = t.take();
        assert_eq!(out.len(), OUTPUT_CAP);
        let last = 3 * OUTPUT_CAP / 1000 - 1;
        assert!(out.ends_with(format!("{last:0999}\n").as_bytes()));
        assert!(t.take().is_empty());
    }

    #[test]
    fn short_output_is_kept_whole() {
        let mut t = Tail::default();
        t.write_all(b"one\ntwo\n").unwrap();
        assert_eq!(t.take(), b"one\ntwo\n");
    }
}
