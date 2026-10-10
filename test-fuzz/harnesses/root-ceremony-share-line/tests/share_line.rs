// Fuzz target: one typed line of a root-key paper share. The first input
// byte picks the sheet and the line number (1..=8), the rest is the typed
// text. Parsing may refuse; nothing may panic. Whatever parses renders back
// to a line that parses to the same bytes.

use root_ceremony::paper::{self, Sheet};

const MAX: usize = 256;

#[test]
fn share_line() {
    bolero::check!().for_each(|input: &[u8]| {
        let Some((&pick, text)) = input.split_first() else {
            return;
        };
        if text.len() > MAX {
            return;
        }
        let sheet = if pick & 1 == 0 { Sheet::A } else { Sheet::B };
        let line = usize::from(pick >> 1) % paper::LINES + 1;
        let Ok(bytes) = paper::parse_line(sheet, line, &String::from_utf8_lossy(text)) else {
            return;
        };
        let rendered = paper::render_line(sheet, line, &bytes);
        assert_eq!(paper::parse_line(sheet, line, &rendered).ok(), Some(bytes), "{rendered:?}");
    });
}
