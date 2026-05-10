#[test]
fn parse_root() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_tuf::Signed::<pkg_tuf::Root>::parse(input);
    });
}
