use std::io::Read;

/// The seam between `pkg-install` and the byte-transport layer.
///
/// Implementations answer "given a content hash, hand me a streaming
/// `Read` over the matching `.pkg-data` blob." pkg-install consults
/// the store at `apply` time using `FetchSpec.data_sha256` keys.
///
/// Why not pass `Vec<u8>` or a path? `pkg-payload`'s reader is
/// streaming-mandatory: extraction never buffers the whole payload.
/// Returning a `Read` plays to that contract -- a file impl returns
/// `BufReader<File>`, an HTTP impl returns the response body, an
/// in-memory test impl returns `Cursor<Vec<u8>>`.
///
/// pkg-install does not handle transport, caching, signing
/// verification, mirroring, or retries -- those are the impl's
/// problem. By the time `open` returns a reader, the bytes it yields
/// are assumed to be the bytes the store has decided are correct for
/// that hash. pkg-payload still hashes-as-it-extracts, so a lying
/// store surfaces as a payload-side mismatch error during `apply`.
pub trait PayloadStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>>;
}
