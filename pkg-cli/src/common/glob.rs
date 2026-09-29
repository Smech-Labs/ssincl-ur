//! The one glob matcher pkg uses.
//!
//! `*` (any run of characters, including `/`) and `?` (exactly one) only --
//! no character classes, no brace expansion. Backtracking on the last star,
//! so it stays linear in practice and needs no dependency.
//!
//! Shared because two surfaces now match patterns against strings -- `pkg
//! search --file` against paths, `pkg license --match` and the `[license]`
//! policy against SPDX ids -- and two nearly-identical matchers would drift
//! into two different pattern languages. Case folding is the caller's:
//! paths are case-sensitive, SPDX ids are not.

pub fn matches(pattern: &str, s: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            retry = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            // The last star swallows one more character and we resume after it.
            pi = s + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// Does `pattern` hold a metacharacter, or is it a literal to compare?
pub fn is_pattern(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_edges() {
        assert!(matches("*", ""));
        assert!(matches("**", "/a/b"));
        assert!(matches("a*b*c", "axxbyyc"));
        assert!(!matches("a*b*c", "axxbyy"));
        assert!(!matches("?", ""));
        assert!(matches("abc", "abc"));
        assert!(!matches("abc", "abcd"));
        // Backtracking: the first star must give ground for the literal tail.
        assert!(matches("*.so.6", "libc.so.6.so.6"));
        // A star in the pattern is a star even where the text has one.
        assert!(matches("a*", "a*b"));
        assert!(matches("*", "*"));
    }

    #[test]
    fn a_literal_is_not_a_pattern() {
        assert!(!is_pattern("GPL-3.0-only"));
        assert!(is_pattern("GPL-*"));
        assert!(is_pattern("GPL-?.0"));
    }
}
