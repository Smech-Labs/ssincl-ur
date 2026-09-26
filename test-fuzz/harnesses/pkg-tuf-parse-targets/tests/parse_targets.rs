#[test]
fn parse_targets() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(env) = pkg_tuf::Signed::<pkg_tuf::Targets>::parse(input) {
            let _ = env.signing_bytes();
        }
    });
}
