#[test]
fn parse_timestamp() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(env) = pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(input) {
            let _ = env.signing_bytes();
        }
    });
}
