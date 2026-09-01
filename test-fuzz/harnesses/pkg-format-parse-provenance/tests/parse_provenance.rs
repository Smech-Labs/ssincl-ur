//! Buildroot attestation records and their stubs are parsed from bytes
//! read out of a published repo, on the path that decides whether a
//! build is trusted. `parse_record` and `parse_stub` are the two entry
//! points; both return `Result`, so a panic or a hang is the failure
//! mode being hunted here.

#[test]
fn parse_record() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(s) = std::str::from_utf8(input) {
            let _ = pkg_format::provenance::parse_record(s);
        }
    });
}

#[test]
fn parse_stub() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(s) = std::str::from_utf8(input) {
            let _ = pkg_format::provenance::parse_stub(s);
        }
    });
}
