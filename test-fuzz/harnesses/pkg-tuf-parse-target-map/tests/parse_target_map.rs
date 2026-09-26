#[test]
fn parse_target_map() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_tuf::parse_target_map(input);
    });
}
