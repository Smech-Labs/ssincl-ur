//! Line (branch) projection: which release line a version belongs to.
//!
//! A version's line is a typed tuple produced by a per-recipe Lua snippet
//! over the `v` table (see [`crate::lua`]). Two versions are on the same
//! line iff their keys are equal -- an equivalence, never an ordering, so a
//! snippet can never produce an inconsistent partition. The default is
//! `major.minor`, which splits e.g. openssl 3.5 from 3.6; a single-track
//! project like curl overrides with `return v.major` so 8.20 and 8.21 share
//! a line.
//!
//! Range comparison stays in [`crate::compare`] (one consistent total order
//! for everyone); Lua only classifies a single version.

use std::fmt;

/// One component of a [`LineKey`]: an integer when the returned value read
/// as one, else its string form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineAtom {
    Int(i64),
    Text(String),
}

impl fmt::Display for LineAtom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineAtom::Int(n) => write!(f, "{n}"),
            LineAtom::Text(s) => f.write_str(s),
        }
    }
}

/// The release line a version belongs to. Equality is the same-line test;
/// `Display` renders the tuple `.`-joined (`[Int(3), Int(5)] -> "3.5"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineKey(pub Vec<LineAtom>);

impl fmt::Display for LineKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, atom) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{atom}")?;
        }
        Ok(())
    }
}

/// The default line projection: `major.minor`. Expressed as Lua (not a Rust
/// shortcut) so there is one uniform evaluation path -- a recipe override is
/// just a different snippet through the same seam.
pub const DEFAULT_LINE: &str = "return v.major, v.minor";

/// The line `version` belongs to under the Lua projection `src`. Pass
/// [`DEFAULT_LINE`] when a recipe declares no override. `Err` is a snippet
/// error (raised, capped, or empty result) -- callers that must not fail on
/// a malformed version treat it as "line unknown".
pub fn line_key(version: &str, src: &str) -> Result<LineKey, String> {
    crate::lua::eval_line(src, version).map(LineKey)
}

/// Whether `a` and `b` are on the same line under `src`.
pub fn same_line(a: &str, b: &str, src: &str) -> Result<bool, String> {
    Ok(line_key(a, src)? == line_key(b, src)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_line_splits_openssl_branches_but_shares_a_curl_track() {
        // openssl: 3.5 and 3.6 are different lines.
        assert!(!same_line("3.5.7", "3.6.2", DEFAULT_LINE).unwrap());
        assert!(same_line("3.5.7", "3.5.5", DEFAULT_LINE).unwrap());
        // curl under default would wrongly split 8.20 from 8.21...
        assert!(!same_line("8.20.0", "8.21.0", DEFAULT_LINE).unwrap());
        // ...but a single-major line collapses them.
        assert!(same_line("8.20.0", "8.21.0", "return v.major").unwrap());
    }

    #[test]
    fn line_key_displays_dot_joined() {
        assert_eq!(line_key("3.5.7", DEFAULT_LINE).unwrap().to_string(), "3.5");
        assert_eq!(line_key("8.21.0", "return v.major").unwrap().to_string(), "8");
        assert_eq!(
            line_key("6.12.0", "return \"lts\", v.major").unwrap().to_string(),
            "lts.6"
        );
    }
}
