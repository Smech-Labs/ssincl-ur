// Fuzz target: root-ceremony's key file, read off a USB stick. Parsing may
// refuse it; nothing may panic. A file that parses declares a KDF cost
// within the caps, so no file can make the tool run an unbounded Argon2,
// and it re-serializes to a file that parses to itself. Opening runs only
// at a cheap declared cost (a real file asks for 1 GiB) and may refuse but
// never panic.

use root_ceremony::keyfile::KeyFile;

const MAX: usize = 4096;
const PASSPHRASE: &[u8] = b"correct horse battery";

#[test]
fn keyfile() {
    bolero::check!().for_each(|input: &[u8]| {
        if input.len() > MAX {
            return;
        }
        let Ok(file) = KeyFile::parse(&String::from_utf8_lossy(input)) else {
            return;
        };
        assert!(file.m_kib <= 4 << 20 && file.t <= 64 && file.p <= 16, "cost past the cap");
        let again = KeyFile::parse(&file.to_text()).expect("a parsed file re-parses");
        assert_eq!(again.to_text(), file.to_text());
        if file.m_kib <= 256 && file.t <= 2 && file.p <= 2 {
            let _ = file.open(PASSPHRASE);
        }
    });
}
