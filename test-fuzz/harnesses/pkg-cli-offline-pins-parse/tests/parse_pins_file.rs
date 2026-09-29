//! `PinsFile::parse` reads the inventory an air-gapped system exported, off
//! removable media. Whatever it accepts must carry well-formed digests and
//! survive its own round trip, or the bundle delta drifts silently.

use pkg_cli::common::offline_pins::PinsFile;

#[test]
fn parse_pins_file() {
    bolero::check!().for_each(|input: &[u8]| {
        let Ok(text) = std::str::from_utf8(input) else {
            return;
        };
        if let Ok(f) = PinsFile::parse(text) {
            for e in &f.installed {
                assert_eq!(e.sha256.len(), 64);
                assert!(e.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            }
            let again = PinsFile::parse(&f.to_toml().unwrap()).unwrap();
            assert_eq!(again.installed, f.installed);
        }
    });
}
