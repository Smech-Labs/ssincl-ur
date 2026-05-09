use crate::Error;

pub(crate) fn check(spdx: &str) -> Result<(), Error> {
    let trimmed = spdx.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: "must be non-empty".into(),
        });
    }
    let mut tokens = tokenize(trimmed).map_err(|m| Error::InvalidPackageField {
        field: "license.spdx",
        message: m,
    })?;
    parse_expr(&mut tokens, 0)?;
    if !tokens.is_empty() {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: format!("unexpected trailing token {:?}", tokens.remove(0)),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    With,
    Id(String),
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
        s if is_license_id(s) => out.push(Tok::Id(s.to_string())),
        s => return Err(format!("invalid SPDX token {s:?}")),
    }
    Ok(())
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

fn parse_expr(tokens: &mut Vec<Tok>, depth: usize) -> Result<(), Error> {
    if depth > 16 {
        return Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: "expression nested too deep".into(),
        });
    }
    parse_term(tokens, depth)?;
    while let Some(t) = tokens.first() {
        match t {
            Tok::And | Tok::Or => {
                tokens.remove(0);
                parse_term(tokens, depth)?;
            }
            _ => break,
        }
    }
    Ok(())
}

fn parse_term(tokens: &mut Vec<Tok>, depth: usize) -> Result<(), Error> {
    parse_atom(tokens, depth)?;
    if matches!(tokens.first(), Some(Tok::With)) {
        tokens.remove(0);
        match tokens.first() {
            Some(Tok::Id(_)) => {
                tokens.remove(0);
                Ok(())
            }
            other => Err(Error::InvalidPackageField {
                field: "license.spdx",
                message: format!("expected exception after WITH, got {other:?}"),
            }),
        }
    } else {
        Ok(())
    }
}

fn parse_atom(tokens: &mut Vec<Tok>, depth: usize) -> Result<(), Error> {
    match tokens.first() {
        Some(Tok::Id(_)) => {
            tokens.remove(0);
            Ok(())
        }
        Some(Tok::LParen) => {
            tokens.remove(0);
            parse_expr(tokens, depth + 1)?;
            match tokens.first() {
                Some(Tok::RParen) => {
                    tokens.remove(0);
                    Ok(())
                }
                other => Err(Error::InvalidPackageField {
                    field: "license.spdx",
                    message: format!("expected ')', got {other:?}"),
                }),
            }
        }
        other => Err(Error::InvalidPackageField {
            field: "license.spdx",
            message: format!("expected identifier or '(', got {other:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::check;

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
}
