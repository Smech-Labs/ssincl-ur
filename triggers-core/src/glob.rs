//! Tiny glob matcher.
//!
//! Two wildcards:
//! - `*`  matches any byte sequence not containing `/`.
//! - `**` matches any byte sequence including `/`.
//!
//! No `?`, no character classes, no brace expansion. The patterns we ship
//! in the default ruleset stay within this subset by design (additions are
//! gated by RFC, see docs/design/triggers.md), so the matcher stays small
//! enough that we don't need a glob crate.
//!
//! Matching is anchored: the pattern must consume the full text. Bytes are
//! compared raw; UTF-8 passes through transparently.

pub fn matches(pattern: &str, text: &str) -> bool {
    matches_bytes(pattern.as_bytes(), text.as_bytes())
}

fn matches_bytes(pat: &[u8], text: &[u8]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    if pat[0] == b'*' {
        let double = pat.len() >= 2 && pat[1] == b'*';
        let after = if double { &pat[2..] } else { &pat[1..] };
        for end in 0..=text.len() {
            if !double && end > 0 && text[end - 1] == b'/' {
                // Single * stops at the first / it would consume.
                break;
            }
            if matches_bytes(after, &text[end..]) {
                return true;
            }
        }
        false
    } else if !text.is_empty() && pat[0] == text[0] {
        matches_bytes(&pat[1..], &text[1..])
    } else {
        false
    }
}
