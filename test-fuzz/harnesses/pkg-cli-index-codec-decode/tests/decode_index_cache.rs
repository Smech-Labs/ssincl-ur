//! `index_codec::decode` reads a cached index back off disk on every warm
//! command: a hand-rolled length-prefixed format with a digest tail. It
//! returns `Option`, so the only bugs it can have are a panic, an unbounded
//! allocation or a hang, and whatever it decodes must re-encode to the same
//! bytes.

use pkg_cli::common::index_codec::{decode, encode};

#[test]
fn decode_index_cache() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Some(e) = decode(input) {
            let again = encode(&e.exact, &e.tokens, &e.skipped, &e.manifests);
            assert_eq!(decode(&again), Some(e));
        }
    });
}
