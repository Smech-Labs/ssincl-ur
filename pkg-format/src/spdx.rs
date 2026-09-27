//! SPDX license expressions: the syntax check the manifest parser runs, and
//! the parsed form a consumer evaluates.
//!
//! [`check`] and [`parse`] accept exactly the same language -- `check` is
//! `parse` with the tree dropped. Acceptance is deliberately lenient about id
//! *spelling* (no SPDX-list membership test, see `docs/design/format.md`) and
//! must stay that way: a consumer that rejected an expression the autobuilder
//! already green-lit would hard-fail a manifest over valid SPDX.

use std::collections::BTreeSet;
use std::iter::Peekable;

use crate::Error;

/// A parsed SPDX license expression.
///
/// `And` and `Or` are flattened n-ary rather than nested binary, so
/// `A AND B AND C` is one `And` of three. Operator precedence follows the
/// SPDX specification -- `WITH` binds tighter than `AND`, which binds tighter
/// than `OR` -- so `A OR B AND C` parses as `A OR (B AND C)`. The syntax
/// check that predates this had no tree and so no precedence to get wrong;
/// every mixed expression in the corpus today is parenthesized, and this is
/// what makes an unparenthesized one mean what SPDX says it means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// One license id, with the exception a `WITH` clause attached to it.
    License {
        id: String,
        exception: Option<String>,
    },
    /// Every obligation applies.
    And(Vec<Expr>),
    /// Any one of these satisfies the whole.
    Or(Vec<Expr>),
}

impl Expr {
    /// Every license id the expression names, without exceptions.
    pub fn ids(&self) -> BTreeSet<&str> {
        let mut out = BTreeSet::new();
        self.walk(&mut |id, _| {
            out.insert(id);
        });
        out
    }

    /// Every exception any `WITH` clause names.
    pub fn exceptions(&self) -> BTreeSet<&str> {
        let mut out = BTreeSet::new();
        self.walk(&mut |_, exc| {
            if let Some(e) = exc {
                out.insert(e);
            }
        });
        out
    }

    /// Does any id or exception use the SPDX `LicenseRef-` /
    /// `DocumentRef-...:LicenseRef-...` escape hatch?
    ///
    /// The escape hatch is part of the standard, not a workaround -- but it
    /// names a license no id resolves, so a consumer that has to *identify*
    /// what it is looking at cannot, and should say so rather than guess.
    pub fn has_license_ref(&self) -> bool {
        self.ids().iter().chain(self.exceptions().iter()).any(|t| is_license_ref(t))
    }

    /// The obligations actually taken on under `permitted`, or `None` when no
    /// choice through the expression avoids everything `permitted` rejects.
    ///
    /// This, not a test over the id list, is what a license policy has to ask.
    /// `Apache-2.0 OR MIT` with Apache-2.0 denied is still available under
    /// MIT; `GPL-2.0-only AND MIT` with MIT denied is not available at all. A
    /// denial over the raw ids gets both of those wrong, in opposite
    /// directions.
    ///
    /// `permitted` is consulted for every id *and* every exception, so a
    /// policy can name either. The returned terms are rendered the way the
    /// expression spells them (`GPL-3.0-or-later WITH GCC-exception-3.1`), so
    /// a caller can print the branch it landed on.
    ///
    /// Among satisfying choices the smallest set wins, ties broken by sort
    /// order: deterministic, and it reports the fewest obligations that
    /// actually suffice rather than whichever branch happened to be first.
    pub fn satisfying_set(&self, permitted: &impl Fn(&str) -> bool) -> Option<BTreeSet<String>> {
        match self {
            Expr::License { id, exception } => {
                if !permitted(id) {
                    return None;
                }
                match exception {
                    Some(e) if !permitted(e) => None,
                    Some(e) => Some(BTreeSet::from([format!("{id} WITH {e}")])),
                    None => Some(BTreeSet::from([id.clone()])),
                }
            }
            Expr::And(parts) => {
                let mut out = BTreeSet::new();
                for p in parts {
                    out.extend(p.satisfying_set(permitted)?);
                }
                Some(out)
            }
            Expr::Or(parts) => parts
                .iter()
                .filter_map(|p| p.satisfying_set(permitted))
                .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b))),
        }
    }

    /// Is `id` an obligation no choice through the expression can avoid?
    ///
    /// The complement -- an id that appears only as one branch of an `OR` --
    /// is a license you are offered, not one you are bound by, and a report
    /// that cannot tell the two apart reads a dual-licensed corpus as far
    /// more encumbered than it is.
    pub fn is_required(&self, id: &str) -> bool {
        self.satisfying_set(&|t: &str| t != id).is_none()
    }

    fn walk<'a>(&'a self, f: &mut impl FnMut(&'a str, Option<&'a str>)) {
        match self {
            Expr::License { id, exception } => f(id, exception.as_deref()),
            Expr::And(parts) | Expr::Or(parts) => {
                for p in parts {
                    p.walk(f);
                }
            }
        }
    }
}

/// The license an id names, with SPDX's grant suffixes removed:
/// `GPL-2.0-or-later`, `GPL-2.0-only` and the deprecated `GPL-2.0+` all reduce
/// to `GPL-2.0`.
///
/// `-only` and `-or-later` say which *grant* a package makes; they do not name
/// different license texts. A scanner that identifies a shipped `COPYING`
/// reports the text it matched (`GPL-2.0-only`) while the recipe declares the
/// grant (`GPL-2.0-or-later`), and comparing those two verbatim reports two
/// thirds of a real installed set as disagreeing with itself. Anything that
/// compares a declared id against a detected one wants this, not the raw id.
pub fn base_id(id: &str) -> &str {
    let id = id.strip_suffix('+').unwrap_or(id);
    id.strip_suffix("-or-later").or_else(|| id.strip_suffix("-only")).unwrap_or(id)
}

/// Parse an SPDX expression, or say why it is not one.
pub fn parse(spdx: &str) -> Result<Expr, Error> {
    let trimmed = spdx.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: "must be non-empty".into(),
        });
    }
    if trimmed.len() > MAX_LEN {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: "expression too long".into(),
        });
    }
    let mut tokens = tokenize(trimmed)
        .map_err(|m| Error::InvalidPackageField {
            field: "license.spdx",
            message: m,
        })?
        .into_iter()
        .peekable();
    let expr = parse_or(&mut tokens, 0)?;
    if let Some(t) = tokens.next() {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: format!("unexpected trailing {}", describe(Some(&t))),
        });
    }
    Ok(expr)
}

// The longest published expression is under 300 bytes.
const MAX_LEN: usize = 4096;

pub(crate) fn check(spdx: &str) -> Result<(), Error> {
    parse(spdx).map(|_| ())
}

type Toks = Peekable<std::vec::IntoIter<Tok>>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    With,
    Id(String),
}

impl std::fmt::Display for Tok {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Tok::LParen => "(",
            Tok::RParen => ")",
            Tok::And => "AND",
            Tok::Or => "OR",
            Tok::With => "WITH",
            Tok::Id(id) => id,
        })
    }
}

fn describe(t: Option<&Tok>) -> String {
    t.map_or_else(|| "end of expression".into(), |t| format!("'{t}'"))
}

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                flush_buf(&mut buf, &mut out)?;
                chars.next();
            }
            '(' => {
                flush_buf(&mut buf, &mut out)?;
                out.push(Tok::LParen);
                chars.next();
            }
            ')' => {
                flush_buf(&mut buf, &mut out)?;
                out.push(Tok::RParen);
                chars.next();
            }
            _ => {
                buf.push(c);
                chars.next();
            }
        }
    }
    flush_buf(&mut buf, &mut out)?;
    Ok(out)
}

fn flush_buf(buf: &mut String, out: &mut Vec<Tok>) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }
    let token = std::mem::take(buf);
    match token.as_str() {
        "AND" => out.push(Tok::And),
        "OR" => out.push(Tok::Or),
        "WITH" => out.push(Tok::With),
        s if is_license_ref(s) => out.push(Tok::Id(s.to_string())),
        s if is_license_id(s) => out.push(Tok::Id(s.to_string())),
        s => return Err(format!("invalid SPDX token {s:?}")),
    }
    Ok(())
}

/// The SPDX license-ref escape hatch: `LicenseRef-<idstring>` or the
/// cross-document `DocumentRef-<idstring>:LicenseRef-<idstring>` form,
/// where idstring is one or more of `[A-Za-z0-9.-]`. This is part of the
/// SPDX standard, not a workaround -- it is how a package names a custom
/// license the SPDX list cannot. The strict `spdx`-crate validation on the
/// publisher side (recipe lint, build-time cross-check) accepts these, so
/// the manifest parser must too: rejecting one here would hard-fail a
/// manifest the autobuilder already green-lit -- breaking the consumer over
/// an expression that is valid SPDX.
///
/// A plain `LicenseRef-Foo` already tokenizes as a generic id; the reason
/// this exists is the `DocumentRef-...:LicenseRef-...` form, whose `:` is
/// not a license-id char.
fn is_license_ref(s: &str) -> bool {
    if let Some((doc, lic)) = s.split_once(':') {
        return doc.strip_prefix("DocumentRef-").is_some_and(is_idstring)
            && lic.strip_prefix("LicenseRef-").is_some_and(is_idstring);
    }
    s.strip_prefix("LicenseRef-").is_some_and(is_idstring)
}

fn is_idstring(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn is_license_id(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    let body_end = if bytes[bytes.len() - 1] == b'+' {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    if body_end == 0 {
        return false;
    }
    bytes[..body_end]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// `or := and (OR and)*` -- the loosest binding, per the SPDX grammar.
fn parse_or(tokens: &mut Toks, depth: usize) -> Result<Expr, Error> {
    if depth > 16 {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: "expression nested too deep".into(),
        });
    }
    let mut parts = vec![parse_and(tokens, depth)?];
    while tokens.next_if_eq(&Tok::Or).is_some() {
        parts.push(parse_and(tokens, depth)?);
    }
    Ok(flatten(Expr::Or, parts))
}

/// `and := term (AND term)*`.
fn parse_and(tokens: &mut Toks, depth: usize) -> Result<Expr, Error> {
    let mut parts = vec![parse_term(tokens, depth)?];
    while tokens.next_if_eq(&Tok::And).is_some() {
        parts.push(parse_term(tokens, depth)?);
    }
    Ok(flatten(Expr::And, parts))
}

fn flatten(ctor: fn(Vec<Expr>) -> Expr, mut parts: Vec<Expr>) -> Expr {
    if parts.len() == 1 {
        parts.pop().expect("length checked")
    } else {
        ctor(parts)
    }
}

/// `term := atom (WITH exception)?`.
///
/// Strict SPDX allows `WITH` only after a license id, never after a
/// parenthesized group. This accepts the group form, as the syntax check
/// before it did, and distributes the exception over the group's leaves:
/// `(A OR B) WITH e` is `(A WITH e) OR (B WITH e)`. Tightening it would
/// reject an expression the publisher-side validator lets through, which is
/// the one thing this parser must never do.
fn parse_term(tokens: &mut Toks, depth: usize) -> Result<Expr, Error> {
    let atom = parse_atom(tokens, depth)?;
    if tokens.next_if_eq(&Tok::With).is_none() {
        return Ok(atom);
    }
    match tokens.next() {
        Some(Tok::Id(exc)) => Ok(with_exception(atom, &exc)),
        other => Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: format!("expected exception after WITH, got {}", describe(other.as_ref())),
        }),
    }
}

/// Attach `exc` to every leaf that does not already carry one. An inner
/// `WITH` is the more specific statement, so `(A WITH x) WITH y` keeps `x`.
fn with_exception(e: Expr, exc: &str) -> Expr {
    match e {
        Expr::License { id, exception: None } => {
            Expr::License { id, exception: Some(exc.to_string()) }
        }
        leaf @ Expr::License { .. } => leaf,
        Expr::And(parts) => Expr::And(parts.into_iter().map(|p| with_exception(p, exc)).collect()),
        Expr::Or(parts) => Expr::Or(parts.into_iter().map(|p| with_exception(p, exc)).collect()),
    }
}

/// `atom := id | '(' or ')'`.
fn parse_atom(tokens: &mut Toks, depth: usize) -> Result<Expr, Error> {
    match tokens.next() {
        Some(Tok::Id(id)) => Ok(Expr::License { id, exception: None }),
        Some(Tok::LParen) => {
            let inner = parse_or(tokens, depth + 1)?;
            match tokens.next() {
                Some(Tok::RParen) => Ok(inner),
                other => Err(Error::InvalidPackageField {
                    field: "license.spdx",
                    message: format!("expected ')', got {}", describe(other.as_ref())),
                }),
            }
        }
        other => Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: format!("expected identifier or '(', got {}", describe(other.as_ref())),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{check, parse, Expr};

    fn lic(id: &str) -> Expr {
        Expr::License { id: id.into(), exception: None }
    }

    fn with(id: &str, exc: &str) -> Expr {
        Expr::License { id: id.into(), exception: Some(exc.into()) }
    }

    fn set(items: &[&str]) -> std::collections::BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// Everything permitted except the named terms.
    fn deny(terms: &[&str]) -> impl Fn(&str) -> bool + use<> {
        let denied: Vec<String> = terms.iter().map(|s| s.to_string()).collect();
        move |t: &str| !denied.iter().any(|d| d == t)
    }

    #[test]
    fn a_grant_suffix_is_not_a_different_license() {
        use super::base_id;
        assert_eq!(base_id("GPL-2.0-or-later"), "GPL-2.0");
        assert_eq!(base_id("GPL-2.0-only"), "GPL-2.0");
        assert_eq!(base_id("GPL-2.0+"), "GPL-2.0");
        assert_eq!(base_id("LGPL-2.1-or-later"), "LGPL-2.1");
        // Nothing to strip, and nothing invented.
        assert_eq!(base_id("MIT"), "MIT");
        assert_eq!(base_id("BSD-3-Clause"), "BSD-3-Clause");
        assert_eq!(base_id("LicenseRef-only-in-name"), "LicenseRef-only-in-name");
        // Only one suffix comes off, and `-only` is not a prefix match.
        assert_eq!(base_id("Apache-2.0"), "Apache-2.0");
    }

    #[test]
    fn a_bare_id_parses_to_a_leaf() {
        assert_eq!(parse("MIT").unwrap(), lic("MIT"));
    }

    #[test]
    fn an_exception_rides_on_its_license() {
        assert_eq!(
            parse("GPL-3.0-or-later WITH GCC-exception-3.1").unwrap(),
            with("GPL-3.0-or-later", "GCC-exception-3.1")
        );
    }

    #[test]
    fn chains_flatten_rather_than_nest() {
        assert_eq!(
            parse("Apache-2.0 AND MIT AND BSD-3-Clause").unwrap(),
            Expr::And(vec![lic("Apache-2.0"), lic("MIT"), lic("BSD-3-Clause")])
        );
        assert_eq!(parse("MIT OR Apache-2.0").unwrap(), Expr::Or(vec![lic("MIT"), lic("Apache-2.0")]));
    }

    // The whole reason the tree has to exist: AND binds tighter than OR, so
    // this is one OR of two, not one AND of two.
    #[test]
    fn and_binds_tighter_than_or() {
        assert_eq!(
            parse("MIT OR GPL-2.0-only AND BSD-3-Clause").unwrap(),
            Expr::Or(vec![lic("MIT"), Expr::And(vec![lic("GPL-2.0-only"), lic("BSD-3-Clause")])])
        );
        assert_eq!(
            parse("GPL-2.0-only AND BSD-3-Clause OR MIT").unwrap(),
            Expr::Or(vec![Expr::And(vec![lic("GPL-2.0-only"), lic("BSD-3-Clause")]), lic("MIT")])
        );
    }

    #[test]
    fn parentheses_override_precedence() {
        assert_eq!(
            parse("(MIT OR Apache-2.0) AND BSD-3-Clause").unwrap(),
            Expr::And(vec![Expr::Or(vec![lic("MIT"), lic("Apache-2.0")]), lic("BSD-3-Clause")])
        );
    }

    // Strict SPDX has no WITH on a group; the syntax check accepted it before
    // the tree existed, so it still does, and the exception distributes.
    #[test]
    fn a_with_on_a_group_distributes_over_its_leaves() {
        assert_eq!(
            parse("(MIT OR Apache-2.0) WITH LLVM-exception").unwrap(),
            Expr::Or(vec![with("MIT", "LLVM-exception"), with("Apache-2.0", "LLVM-exception")])
        );
    }

    #[test]
    fn an_inner_exception_is_the_more_specific_one_and_wins() {
        assert_eq!(
            parse("(MIT WITH inner) WITH outer").unwrap(),
            with("MIT", "inner")
        );
    }

    #[test]
    fn ids_and_exceptions_are_reported_apart() {
        let e = parse("GPL-3.0-or-later WITH GCC-exception-3.1 AND MIT").unwrap();
        assert_eq!(e.ids(), ["GPL-3.0-or-later", "MIT"].into_iter().collect());
        assert_eq!(e.exceptions(), ["GCC-exception-3.1"].into_iter().collect());
    }

    #[test]
    fn the_escape_hatch_is_visible_wherever_it_sits() {
        assert!(!parse("MIT AND Apache-2.0").unwrap().has_license_ref());
        assert!(parse("MIT OR LicenseRef-vendor").unwrap().has_license_ref());
        assert!(parse("DocumentRef-x:LicenseRef-y").unwrap().has_license_ref());
        assert!(parse("GPL-2.0-only WITH LicenseRef-custom").unwrap().has_license_ref());
        // A prefix, not a substring: an ordinary id that merely contains the
        // word is an ordinary id.
        assert!(!parse("NotALicenseRef-x").unwrap().has_license_ref());
    }

    #[test]
    fn an_or_survives_one_denied_branch() {
        let e = parse("Apache-2.0 OR MIT").unwrap();
        assert_eq!(e.satisfying_set(&deny(&["Apache-2.0"])), Some(set(&["MIT"])));
        assert_eq!(e.satisfying_set(&deny(&["MIT"])), Some(set(&["Apache-2.0"])));
        assert_eq!(e.satisfying_set(&deny(&["MIT", "Apache-2.0"])), None);
    }

    #[test]
    fn an_and_does_not_survive_any_denied_term() {
        let e = parse("GPL-2.0-only AND MIT").unwrap();
        assert_eq!(e.satisfying_set(&deny(&[])), Some(set(&["GPL-2.0-only", "MIT"])));
        assert_eq!(e.satisfying_set(&deny(&["MIT"])), None);
    }

    #[test]
    fn the_smallest_satisfying_choice_wins() {
        // Taking MIT alone is fewer obligations than the AND branch, and the
        // answer must not depend on which branch was written first.
        let e = parse("(GPL-2.0-only AND BSD-3-Clause) OR MIT").unwrap();
        assert_eq!(e.satisfying_set(&deny(&[])), Some(set(&["MIT"])));
        let flipped = parse("MIT OR (GPL-2.0-only AND BSD-3-Clause)").unwrap();
        assert_eq!(flipped.satisfying_set(&deny(&[])), Some(set(&["MIT"])));
        // Equal sizes fall back to sort order, so the choice is still stable.
        let tie = parse("Zlib OR MIT").unwrap();
        assert_eq!(tie.satisfying_set(&deny(&[])), Some(set(&["MIT"])));
    }

    #[test]
    fn a_denied_exception_denies_its_license() {
        let e = parse("GPL-3.0-or-later WITH GCC-exception-3.1").unwrap();
        assert_eq!(e.satisfying_set(&deny(&[])), Some(set(&["GPL-3.0-or-later WITH GCC-exception-3.1"])));
        assert_eq!(e.satisfying_set(&deny(&["GCC-exception-3.1"])), None);
        assert_eq!(e.satisfying_set(&deny(&["GPL-3.0-or-later"])), None);
    }

    #[test]
    fn required_is_what_no_choice_can_avoid() {
        let e = parse("MIT AND (GPL-2.0-only OR BSD-3-Clause)").unwrap();
        assert!(e.is_required("MIT"));
        assert!(!e.is_required("GPL-2.0-only"));
        assert!(!e.is_required("BSD-3-Clause"));
        // An id the expression does not name binds nothing.
        assert!(!e.is_required("Zlib"));
        // A lone id is unavoidable by definition.
        assert!(parse("MIT").unwrap().is_required("MIT"));
    }

    // The same id on both sides of an OR is still required: every choice
    // takes it on.
    #[test]
    fn an_id_on_every_branch_is_required() {
        let e = parse("MIT OR (MIT AND Zlib)").unwrap();
        assert!(e.is_required("MIT"));
        assert!(!e.is_required("Zlib"));
    }

    #[test]
    fn accepts_simple_id() {
        check("MIT").unwrap();
    }

    #[test]
    fn accepts_or_later_in_id() {
        check("GPL-3.0-or-later").unwrap();
    }

    #[test]
    fn accepts_with_exception() {
        check("GPL-3.0-or-later WITH GCC-exception-3.1").unwrap();
    }

    #[test]
    fn accepts_and_chain() {
        check("Apache-2.0 AND MIT AND BSD-3-Clause").unwrap();
    }

    #[test]
    fn accepts_or_chain() {
        check("MIT OR Apache-2.0").unwrap();
    }

    #[test]
    fn accepts_parenthesized() {
        check("(MIT OR Apache-2.0) AND BSD-3-Clause").unwrap();
    }

    #[test]
    fn accepts_plus_suffix() {
        check("LGPL-2.1+").unwrap();
    }

    #[test]
    fn accepts_licenseref_escape_hatch() {
        check("LicenseRef-MyCustom").unwrap();
        check("LicenseRef-licenses-custom.txt").unwrap();
    }

    #[test]
    fn accepts_licenseref_in_expression() {
        check("MIT OR LicenseRef-MyCustom").unwrap();
        check("(LicenseRef-Foo OR MIT) AND Apache-2.0").unwrap();
    }

    #[test]
    fn accepts_documentref_licenseref() {
        check("DocumentRef-spdx-tool:LicenseRef-MyCustom").unwrap();
    }

    #[test]
    fn rejects_licenseref_with_invalid_char() {
        // A slash is not a valid SPDX idstring char; the canonical `spdx`
        // crate rejects it too. The valid escape hatch uses '-' / '.'.
        assert!(check("LicenseRef-licenses/custom.txt").is_err());
    }

    #[test]
    fn rejects_lowercase_or() {
        assert!(check("MIT or Apache-2.0").is_err());
    }

    #[test]
    fn rejects_two_adjacent_ids() {
        assert!(check("Probably MIT or whatever").is_err());
    }

    #[test]
    fn rejects_empty() {
        assert!(check("").is_err());
    }

    #[test]
    fn rejects_lone_operator() {
        assert!(check("AND").is_err());
    }

    #[test]
    fn rejects_unbalanced_paren() {
        assert!(check("(MIT").is_err());
        assert!(check("MIT)").is_err());
    }

    #[test]
    fn rejects_with_at_end() {
        assert!(check("GPL-3.0-or-later WITH").is_err());
    }

    // Below the length cap, so it drives the parser directly: popping the
    // front of a Vec made this chain take minutes.
    #[test]
    fn errors_name_the_token_as_written() {
        let msg = |s: &str| check(s).unwrap_err().to_string();
        assert!(msg("MIT AND").contains("expected identifier or '(', got end of expression"));
        assert!(msg("(MIT").contains("expected ')', got end of expression"));
        assert!(msg("MIT WITH (").contains("expected exception after WITH, got '('"));
        assert!(msg("MIT) GPL").contains("unexpected trailing ')'"));
        assert!(msg("(MIT OR GPL AND").contains("got end of expression"));
        for s in ["MIT AND", "(MIT", "MIT WITH (", "MIT) GPL", "MIT WITH AND"] {
            let m = msg(s);
            assert!(!m.contains("Some(") && !m.contains("None") && !m.contains("Id("), "{m}");
        }
    }

    #[test]
    fn a_long_flat_chain_parses_in_linear_time() {
        use super::{parse_or, Tok};
        let mut toks = vec![Tok::Id("MIT".into())];
        for _ in 0..200_000 {
            toks.extend([Tok::And, Tok::Id("MIT".into())]);
        }
        let start = std::time::Instant::now();
        let e = parse_or(&mut toks.into_iter().peekable(), 0).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(matches!(e, Expr::And(parts) if parts.len() == 200_001));
    }

    #[test]
    fn an_expression_past_the_length_cap_is_refused_up_front() {
        let at_cap = format!("{}MIT", "M".repeat(super::MAX_LEN - 3));
        check(&at_cap).unwrap();
        let err = check(&format!("{at_cap}T")).unwrap_err().to_string();
        assert!(err.contains("expression too long"), "{err}");
    }
}
