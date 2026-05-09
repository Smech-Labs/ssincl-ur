#[test]
fn decode_pubkey() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(s) = std::str::from_utf8(input) {
            let _ = pkg_sign::decode_pubkey(s);
        }
    });
}
