// Fuzz target: pkg_state::fuzz::roots_load, the roots.toml parse every
// open runs; whatever it accepts must round-trip through the writer
// update_roots uses.

#[test]
fn roots_load() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_state::fuzz::roots_load(input);
    });
}
