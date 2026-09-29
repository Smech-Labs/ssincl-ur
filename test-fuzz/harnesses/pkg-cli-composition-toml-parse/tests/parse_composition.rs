//! `CompositionToml::parse` turns an operator's descriptor into an image
//! plan, validation included. Arbitrary text must be accepted or refused,
//! never panic.

use pkg_cli::common::composition_toml::CompositionToml;

#[test]
fn parse_composition() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = CompositionToml::parse(text, std::path::Path::new("fuzz.toml"));
        }
    });
}
