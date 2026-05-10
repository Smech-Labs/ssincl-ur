#[test]
fn signature_from_hex() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(s) = std::str::from_utf8(input) {
            let _ = pkg_sign::Signature::from_hex(s);
        }
    });
}
