//! The parsers pkg-fetch runs on untrusted bytes, over a slice, for the
//! test-fuzz harnesses. Same code paths as [`fetch`](crate::fetch).

use crate::Error;

/// The digest Auto takes from a sibling `<filename>.sha256` or a
/// `SHA256SUMS` body.
pub fn sidecar_sha256(body: &str, filename: &str) -> Option<String> {
    crate::sidecar_sha256(body, filename)
}

/// The host an allowed-hosts policy is checked against.
pub fn url_host(url: &str) -> Result<String, Error> {
    crate::url_host(url)
}

/// The parent URL and file name Auto derives its sibling probes from.
pub fn split_url_filename(url: &str) -> Option<(&str, &str)> {
    crate::split_url_filename(url)
}

/// Whether GpgSig would go on to verify a `.sig` holding `bytes`.
pub fn detached_signature(bytes: &[u8]) -> Result<(), Error> {
    let mut refused = None;
    for sig in crate::parse_detached_signatures(bytes)? {
        match crate::check_signature_rules(&sig) {
            Ok(()) => return Ok(()),
            Err(e) => {
                refused.get_or_insert(e);
            }
        }
    }
    refused.map_or(Ok(()), Err)
}

/// The keys GpgSig would load from a keyring file holding `bytes`.
pub fn keyring(bytes: &[u8]) -> usize {
    let mut keys = Vec::new();
    crate::parse_keys(bytes, &mut keys);
    keys.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_answer_over_bytes() {
        let hex = "ab".repeat(32);
        assert_eq!(sidecar_sha256(&format!("{hex}  f.tgz\n"), "f.tgz"), Some(hex));
        assert_eq!(url_host("https://h.example/f").unwrap(), "h.example");
        assert_eq!(split_url_filename("https://h/a/f.tgz"), Some(("https://h/a", "f.tgz")));
        assert!(matches!(detached_signature(b"junk"), Err(Error::GpgSignatureInvalid { .. })));
        assert_eq!(keyring(b"junk"), 0);
    }
}
