// Fuzz target: pkg_fetch::fuzz::keyring, the armored-many-then-binary key
// parse GpgSig runs on each keyring file. Keyrings come from recipes and
// keyservers, so the bytes are only as trusted as their source.

#[test]
fn keyring() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_fetch::fuzz::keyring(input);
    });
}
