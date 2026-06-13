//! Artifact download + sha256.
//!
//! Computes the sha256 that [`crate::bump::bump_recipe`] stamps on
//! the primary source, by streaming the new artifact through the
//! hasher -- a tarball is never buffered in memory, and a byte cap
//! aborts a runaway (or hostile) response. Separate from
//! [`crate::fetcher::Fetcher`] on purpose: that trait carries a
//! `String` body sized for JSON API responses; this one hands back
//! a reader.

use std::io::Read;

use sha2::{Digest, Sha256};

use crate::error::Error;

/// Default artifact byte cap: generous for source tarballs (gcc is
/// well under 200 MiB) while still bounding a runaway download.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Streaming byte access to a URL, mockable for tests.
pub trait ByteSource: Send + Sync {
    /// Open `url` for reading. Non-2xx statuses come back as
    /// [`Error::HttpStatus`]; transport errors as [`Error::Http`].
    fn open(&self, url: &str) -> Result<Box<dyn Read>, Error>;
}

/// Real byte source backed by ureq.
pub struct UreqByteSource {
    agent: ureq::Agent,
}

impl UreqByteSource {
    pub fn new() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .user_agent(concat!("upstream-watcher/", env!("CARGO_PKG_VERSION")))
                .build(),
        }
    }
}

impl Default for UreqByteSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteSource for UreqByteSource {
    fn open(&self, url: &str) -> Result<Box<dyn Read>, Error> {
        match self.agent.get(url).call() {
            Ok(resp) => Ok(Box::new(resp.into_reader())),
            // Unlike Fetcher::get there is no 404-as-data case for
            // an artifact download: any non-2xx is a hard error.
            Err(ureq::Error::Status(status, _)) => Err(Error::HttpStatus {
                url: url.to_string(),
                status,
            }),
            Err(source) => Err(Error::Http {
                url: url.to_string(),
                source: Box::new(source),
            }),
        }
    }
}

/// Download `url` through `source` and return the lowercase-hex
/// sha256 of its bytes. Aborts with [`Error::BadResponse`] once more
/// than `max_bytes` have been read.
pub fn fetch_sha256(url: &str, source: &dyn ByteSource, max_bytes: u64) -> Result<String, Error> {
    let mut reader = source.open(url)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|source| Error::Http {
            url: url.to_string(),
            source: Box::new(source),
        })?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(Error::BadResponse {
                url: url.to_string(),
                message: format!("artifact exceeds {max_bytes} byte cap"),
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn default_max_artifact_bytes_is_4_gib() {
        // Pins the 4 * 1024 * 1024 * 1024 product; any `* -> +` shrinks
        // the cap drastically.
        assert_eq!(DEFAULT_MAX_ARTIFACT_BYTES, 4_294_967_296);
    }

    struct MemSource(Vec<u8>);

    impl ByteSource for MemSource {
        fn open(&self, _url: &str) -> Result<Box<dyn Read>, Error> {
            Ok(Box::new(io::Cursor::new(self.0.clone())))
        }
    }

    struct FailingOpen;

    impl ByteSource for FailingOpen {
        fn open(&self, url: &str) -> Result<Box<dyn Read>, Error> {
            Err(Error::HttpStatus {
                url: url.to_string(),
                status: 404,
            })
        }
    }

    struct FailingRead;

    impl ByteSource for FailingRead {
        fn open(&self, _url: &str) -> Result<Box<dyn Read>, Error> {
            struct Broken;
            impl Read for Broken {
                fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("connection reset"))
                }
            }
            Ok(Box::new(Broken))
        }
    }

    #[test]
    fn hashes_known_bytes() {
        let s = MemSource(b"hello world".to_vec());
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn hashes_empty_body() {
        let s = MemSource(Vec::new());
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hashes_bodies_larger_than_one_read_buffer() {
        let body = vec![0xabu8; 200 * 1024];
        let expected = hex::encode(Sha256::digest(&body));
        let s = MemSource(body);
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            expected
        );
    }

    #[test]
    fn enforces_byte_cap() {
        let s = MemSource(vec![0u8; 1000]);
        let err = fetch_sha256("u", &s, 999).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("999 byte cap"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn body_exactly_at_cap_passes() {
        let s = MemSource(vec![0u8; 1000]);
        fetch_sha256("u", &s, 1000).unwrap();
    }

    #[test]
    fn surfaces_open_failure() {
        let err = fetch_sha256("u", &FailingOpen, 10).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 404, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn surfaces_mid_stream_read_failure() {
        let err = fetch_sha256("u", &FailingRead, 10).unwrap_err();
        assert!(matches!(err, Error::Http { .. }), "{err:?}");
    }
}
