//! The `.crate` checksums rust_plan reads from a caller-supplied
//! Cargo.lock. Every key it returns names a crate and a version.

#[test]
fn parse_lock_checksums() {
    bolero::check!().for_each(|input: &[u8]| {
        let Ok(text) = std::str::from_utf8(input) else {
            return;
        };
        if let Ok(sums) = designer::fuzz::parse_lock_checksums(text) {
            for key in sums.keys() {
                assert!(key.contains(' '), "{key:?} is not \"<name> <version>\"");
            }
        }
    });
}
