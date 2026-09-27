use std::io::Read;

/// The seam to the byte transport: a streaming `Read` over the `.pkg-data`
/// blob with a given sha256, since pkg-payload never buffers a whole payload.
/// Transport, caching and retries are the implementation's; a store that
/// hands back the wrong bytes still fails extraction, which hashes as it goes.
pub trait PayloadStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>>;
}
