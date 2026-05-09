#[test]
fn parse_manifest() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_format::parse(input);
    });
}
