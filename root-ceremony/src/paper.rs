//! The two hand-written sheets: A is random, B is the seed XOR A. See
//! docs/components/root-ceremony.md, "Formats".

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;

pub const LINES: usize = 8;
const LINE_BYTES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sheet {
    A,
    B,
}

impl Sheet {
    pub fn letter(self) -> char {
        match self {
            Sheet::A => 'A',
            Sheet::B => 'B',
        }
    }
}

pub type Share = Zeroizing<[u8; 32]>;

pub fn split(seed: &[u8; 32]) -> (Share, Share) {
    let mut a = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(a.as_mut_slice());
    let b = xor(seed, &a);
    (a, b)
}

pub fn join(a: &[u8; 32], b: &[u8; 32]) -> Share {
    xor(a, b)
}

fn xor(x: &[u8; 32], y: &[u8; 32]) -> Share {
    let mut out = Zeroizing::new([0u8; 32]);
    for (o, (p, q)) in out.iter_mut().zip(x.iter().zip(y)) {
        *o = p ^ q;
    }
    out
}

/// High nibble: Luhn mod 16 over sheet, line and the 8 digits, which catches
/// every single misread digit. Low nibble: SHA-256, for what Luhn misses.
pub fn checksum(sheet: Sheet, line: usize, bytes: &[u8; LINE_BYTES]) -> u8 {
    let sheet_code = match sheet {
        Sheet::A => 0xa,
        Sheet::B => 0xb,
    };
    let mut digits = vec![sheet_code, line as u8];
    digits.extend(bytes.iter().flat_map(|b| [b >> 4, b & 0xf]));
    let mut h = Sha256::new();
    h.update(b"root-ceremony share\n");
    h.update(&digits);
    luhn16(&digits) * 16 + (h.finalize()[0] & 0xf)
}

fn luhn16(digits: &[u8]) -> u8 {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let v = u32::from(d) * if i % 2 == 0 { 2 } else { 1 };
            if v > 15 { v - 15 } else { v }
        })
        .sum();
    ((16 - sum % 16) % 16) as u8
}

pub fn line_bytes(share: &[u8; 32], line: usize) -> [u8; LINE_BYTES] {
    let start = (line - 1) * LINE_BYTES;
    share[start..start + LINE_BYTES].try_into().expect("8 lines of 4 bytes")
}

pub fn render_line(sheet: Sheet, line: usize, bytes: &[u8; LINE_BYTES]) -> Zeroizing<String> {
    let h = Zeroizing::new(hex::encode(bytes));
    Zeroizing::new(format!(
        "{line}: {} {} {:02x}",
        &h[..4],
        &h[4..],
        checksum(sheet, line, bytes)
    ))
}

pub fn render(sheet: Sheet, share: &[u8; 32], keyid: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(format!(
        "ROOT KEY -- SHEET {} OF 2 -- keyid {}\n",
        sheet.letter(),
        &keyid[..16.min(keyid.len())]
    ));
    for line in 1..=LINES {
        out.push_str(&render_line(sheet, line, &line_bytes(share, line)));
        out.push('\n');
    }
    out
}

/// One typed line: an optional `N:` prefix, then 10 hex characters in any
/// grouping and case.
pub fn parse_line(sheet: Sheet, line: usize, text: &str) -> Result<[u8; LINE_BYTES], Error> {
    let mut body = text.trim();
    if let Some((prefix, rest)) = body.split_once(':') {
        if prefix.trim() != line.to_string() {
            return Err(Error::Share(format!(
                "sheet {} line {line}: this is labelled line {}",
                sheet.letter(),
                prefix.trim()
            )));
        }
        body = rest;
    }
    let digits: Zeroizing<String> = Zeroizing::new(
        body.chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect(),
    );
    let raw = match hex::decode(digits.as_bytes()) {
        Ok(raw) if raw.len() == LINE_BYTES + 1 => Zeroizing::new(raw),
        _ => {
            return Err(Error::Share(format!(
                "sheet {} line {line}: expected 10 hex characters (8 of key, 2 of checksum)",
                sheet.letter()
            )));
        }
    };
    let bytes: [u8; LINE_BYTES] = raw[..LINE_BYTES].try_into().expect("length checked");
    if checksum(sheet, line, &bytes) != raw[LINE_BYTES] {
        return Err(Error::Share(format!(
            "sheet {} line {line}: checksum does not match -- a misread character, \
             or a line from another place or sheet",
            sheet.letter()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn lines_of(sheet: Sheet, share: &[u8; 32]) -> Vec<String> {
        (1..=LINES).map(|l| render_line(sheet, l, &line_bytes(share, l)).to_string()).collect()
    }

    fn reassemble(sheet: Sheet, lines: &[String]) -> Result<[u8; 32], Error> {
        let mut out = [0u8; 32];
        for (i, text) in lines.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&parse_line(sheet, i + 1, text)?);
        }
        Ok(out)
    }

    proptest! {
        #[test]
        fn shares_rejoin_to_the_seed_through_paper(seed in any::<[u8; 32]>()) {
            let (a, b) = split(&seed);
            let a2 = reassemble(Sheet::A, &lines_of(Sheet::A, &a)).unwrap();
            let b2 = reassemble(Sheet::B, &lines_of(Sheet::B, &b)).unwrap();
            prop_assert_eq!(*join(&a2, &b2), seed);
        }

        #[test]
        fn grouping_case_and_prefix_do_not_matter(bytes in any::<[u8; 4]>(), line in 1usize..=8) {
            let canon = render_line(Sheet::B, line, &bytes);
            let body = canon.split_once(": ").unwrap().1;
            let loose = body.replace(' ', "").to_uppercase();
            prop_assert_eq!(parse_line(Sheet::B, line, &loose).unwrap(), bytes);
            prop_assert_eq!(parse_line(Sheet::B, line, &format!(" {line} : {body} ")).unwrap(), bytes);
        }
    }

    #[test]
    fn sheet_a_alone_is_not_the_seed() {
        let seed = [9u8; 32];
        let (a, b) = split(&seed);
        assert_ne!(*a, seed);
        assert_ne!(*b, seed);
        assert_ne!(*a, *b);
    }

    #[test]
    fn every_single_character_substitution_is_caught() {
        let share: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37));
        for line in 1..=LINES {
            let good = render_line(Sheet::A, line, &line_bytes(&share, line));
            let (prefix, body) = good.split_once(": ").unwrap();
            for (i, c) in body.char_indices().filter(|(_, c)| *c != ' ') {
                for d in "0123456789abcdef".chars().filter(|d| *d != c) {
                    let mut typo = body.to_string();
                    typo.replace_range(i..i + 1, &d.to_string());
                    let got = parse_line(Sheet::A, line, &format!("{prefix}: {typo}"));
                    assert!(got.is_err(), "line {line}: {typo} passed");
                }
            }
        }
    }

    #[test]
    fn luhn16_catches_every_single_digit_change() {
        let digits = [0xa, 3, 1, 2, 3, 4, 5, 6, 7, 8];
        let c = luhn16(&digits);
        for i in 0..digits.len() {
            for d in 0..16u8 {
                if d != digits[i] {
                    let mut t = digits;
                    t[i] = d;
                    assert_ne!(luhn16(&t), c, "position {i} -> {d}");
                }
            }
        }
    }

    fn vector_share() -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
    }

    #[test]
    fn sheets_render_as_they_were_printed() {
        let keyid = "0123456789abcdef".repeat(4);
        assert_eq!(
            render(Sheet::A, &vector_share(), &keyid).as_str(),
            "ROOT KEY -- SHEET A OF 2 -- keyid 0123456789abcdef\n\
             1: 0b30 557a f6\n2: 9fc4 e90e 8c\n3: 3358 7da2 1a\n4: c7ec 1136 b4\n\
             5: 5b80 a5ca 33\n6: ef14 395e c9\n7: 83a8 cdf2 5e\n8: 173c 6186 e3\n"
        );
        assert_eq!(
            render(Sheet::B, &vector_share(), &keyid).as_str(),
            "ROOT KEY -- SHEET B OF 2 -- keyid 0123456789abcdef\n\
             1: 0b30 557a ea\n2: 9fc4 e90e 7a\n3: 3358 7da2 04\n4: c7ec 1136 a5\n\
             5: 5b80 a5ca 24\n6: ef14 395e ba\n7: 83a8 cdf2 45\n8: 173c 6186 db\n"
        );
        assert_eq!(parse_line(Sheet::A, 6, "ef14 395e c9").unwrap(), [0xef, 0x14, 0x39, 0x5e]);
    }

    #[test]
    fn luhn16_vectors() {
        let cases: [(&[u8], u8); 8] = [
            (&[0], 0),
            (&[1], 14),
            (&[8], 15),
            (&[0xf], 1),
            (&[0xf, 0], 1),
            (&[7, 0xc], 0),
            (&[0xa, 3, 1, 2, 3, 4, 5, 6, 7, 8], 7),
            (&[0xb, 8, 0xf, 0xf, 0xf, 0xf, 0xf, 0xf, 0xf, 0xf], 12),
        ];
        for (digits, want) in cases {
            assert_eq!(luhn16(digits), want, "{digits:?}");
        }
    }

    #[test]
    fn every_adjacent_transposition_is_caught() {
        let share = vector_share();
        for sheet in [Sheet::A, Sheet::B] {
            for line in 1..=LINES {
                let good = render_line(sheet, line, &line_bytes(&share, line));
                let body: Vec<char> = good.split_once(": ").unwrap().1.chars().filter(|c| *c != ' ').collect();
                for i in 0..body.len() - 1 {
                    if body[i] != body[i + 1] {
                        let mut swapped = body.clone();
                        swapped.swap(i, i + 1);
                        let typo: String = swapped.iter().collect();
                        assert!(parse_line(sheet, line, &typo).is_err(), "{} line {line}: {typo} passed", sheet.letter());
                    }
                }
            }
        }
    }

    #[test]
    fn a_swapped_line_or_wrong_sheet_is_caught() {
        let share: [u8; 32] = std::array::from_fn(|i| i as u8);
        let lines = lines_of(Sheet::A, &share);
        let body = |l: &String| l.split_once(": ").unwrap().1.to_string();
        assert!(parse_line(Sheet::A, 2, &body(&lines[2])).is_err());
        assert!(parse_line(Sheet::B, 1, &body(&lines[0])).is_err());
        let e = parse_line(Sheet::A, 2, &lines[2]).unwrap_err().to_string();
        assert!(e.contains("labelled line 3"), "{e}");
    }

    #[test]
    fn short_long_and_non_hex_lines_are_refused() {
        for bad in ["", "3f9a 01bc", "3f9a 01bc e7 00", "3g9a 01bc e7", "3f9a\u{0}01bc e7"] {
            let e = parse_line(Sheet::A, 1, bad).unwrap_err().to_string();
            assert!(e.contains("expected 10 hex"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn a_sheet_names_its_letter_and_keyid_prefix() {
        let text = render(Sheet::B, &[0; 32], &"ab".repeat(32));
        assert!(text.starts_with("ROOT KEY -- SHEET B OF 2 -- keyid abababababababab\n"));
        assert_eq!(text.lines().count(), 1 + LINES);
    }
}
