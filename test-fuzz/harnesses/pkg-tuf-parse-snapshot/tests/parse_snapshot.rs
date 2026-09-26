#[test]
fn parse_snapshot() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(env) = pkg_tuf::Signed::<pkg_tuf::Snapshot>::parse(input) {
            let _ = env.signing_bytes();
        }
    });
}
