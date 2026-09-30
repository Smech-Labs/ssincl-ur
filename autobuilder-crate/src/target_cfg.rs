//! Evaluating `[target.<spec>.dependencies]` conditions against the build
//! target. A `spec` is either an explicit target triple
//! (`aarch64-linux-android`) or a `cfg(...)` expression
//! (`cfg(unix)`, `cfg(all(target_os = "linux", target_arch = "x86_64"))`).
//!
//! Dependency selection is a resolve-time decision made from the target's
//! *built-in* cfgs only -- a `build.rs` cannot influence which dependencies are
//! linked -- so custom cfg idents a crate sets via its build script or RUSTFLAGS
//! (`rustix_use_libc`, `miri`, ...) are UNSET here and evaluate to false,
//! matching cargo. Unknown keys and idents are false; the grammar is
//! `all`/`any`/`not` over bare idents and `key = "value"` predicates.

use std::collections::BTreeMap;

/// Built-in cfg facts for a build target.
#[derive(Debug, Clone)]
pub struct TargetFacts {
    triple: String,
    keys: BTreeMap<&'static str, String>,
    flags: BTreeMap<&'static str, bool>,
}

impl TargetFacts {
    fn ident(&self, name: &str) -> bool {
        self.flags.get(name).copied().unwrap_or(false)
    }
    fn key(&self, key: &str, val: &str) -> bool {
        self.keys.get(key).map(|v| v == val).unwrap_or(false)
    }
}

/// Built-in cfg facts for an Ur Project arch. x86_64 today; every Ur Project target is
/// 64-bit little-endian linux-gnu, so other arches take the same shape with
/// their arch string (aarch64 is deferred but slots in here).
pub fn facts_for(arch: &str) -> TargetFacts {
    let mut keys: BTreeMap<&'static str, String> = BTreeMap::new();
    keys.insert("target_arch", arch.to_string());
    keys.insert("target_os", "linux".to_string());
    keys.insert("target_family", "unix".to_string());
    keys.insert("target_env", "gnu".to_string());
    keys.insert("target_vendor", "unknown".to_string());
    keys.insert("target_pointer_width", "64".to_string());
    keys.insert("target_endian", "little".to_string());
    let mut flags: BTreeMap<&'static str, bool> = BTreeMap::new();
    flags.insert("unix", true);
    flags.insert("windows", false);
    TargetFacts { triple: format!("{arch}-unknown-linux-gnu"), keys, flags }
}

/// Does a `[target.<spec>]` table apply to this target? A `cfg(...)` spec is
/// parsed and evaluated; anything else is matched literally as a target triple.
pub fn spec_matches(spec: &str, facts: &TargetFacts) -> bool {
    let spec = spec.trim();
    match spec.strip_prefix("cfg(").and_then(|s| s.strip_suffix(')')) {
        Some(inner) => {
            let toks = tokenize(inner);
            let mut pos = 0;
            let v = eval(&toks, &mut pos, facts, 0);
            // A well-formed cfg consumes all tokens; trailing junk -> no match.
            v && pos == toks.len()
        }
        None => spec == facts.triple,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Open,
    Close,
    Comma,
    Eq,
    Ident(String),
    Str(String),
    Bad,
}

fn tokenize(s: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            '(' => {
                out.push(Tok::Open);
                chars.next();
            }
            ')' => {
                out.push(Tok::Close);
                chars.next();
            }
            ',' => {
                out.push(Tok::Comma);
                chars.next();
            }
            '=' => {
                out.push(Tok::Eq);
                chars.next();
            }
            '"' => {
                chars.next();
                let mut s = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    s.push(c);
                }
                out.push(if closed { Tok::Str(s) } else { Tok::Bad });
            }
            c if c.is_whitespace() => {
                chars.next();
            }
            _ => {
                let mut id = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_alphanumeric() || c == '_' {
                        id.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if id.is_empty() {
                    out.push(Tok::Bad);
                    chars.next();
                } else {
                    out.push(Tok::Ident(id));
                }
            }
        }
    }
    out
}

const MAX_DEPTH: usize = 64;

/// Evaluate one cfg expression starting at `*pos`, advancing past it.
fn eval(toks: &[Tok], pos: &mut usize, facts: &TargetFacts, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return abort(toks, pos);
    }
    let Some(Tok::Ident(name)) = toks.get(*pos) else {
        return abort(toks, pos);
    };
    let name = name.clone();
    *pos += 1;
    match toks.get(*pos) {
        // `all(...)` / `any(...)` / `not(...)` / unknown-fn(...)
        Some(Tok::Open) => {
            *pos += 1;
            let combine = match name.as_str() {
                "all" => Combine::All,
                "any" => Combine::Any,
                "not" => Combine::Not,
                _ => Combine::Unknown,
            };
            let mut acc = matches!(combine, Combine::All);
            let mut first = true;
            loop {
                match toks.get(*pos) {
                    Some(Tok::Close) | None => {
                        *pos += 1;
                        break;
                    }
                    Some(Tok::Comma) => {
                        *pos += 1;
                    }
                    _ => {
                        let v = eval(toks, pos, facts, depth + 1);
                        match combine {
                            Combine::All => acc = acc && v,
                            Combine::Any => acc = acc || v,
                            Combine::Not => acc = !v,
                            Combine::Unknown => acc = false,
                        }
                        first = false;
                    }
                }
            }
            // `not()` with no operand, or an empty list, is not a real cfg.
            if first && matches!(combine, Combine::Not) {
                return false;
            }
            acc
        }
        // `key = "value"`
        Some(Tok::Eq) => {
            *pos += 1;
            match toks.get(*pos) {
                Some(Tok::Str(val)) => {
                    *pos += 1;
                    facts.key(&name, val)
                }
                _ => false,
            }
        }
        // bare ident (`unix`, `rustix_use_libc`, ...)
        _ => facts.ident(&name),
    }
}

// Jump past the end so every enclosing list stops and spec_matches sees
// unconsumed input.
fn abort(toks: &[Tok], pos: &mut usize) -> bool {
    *pos = toks.len() + 1;
    false
}

enum Combine {
    All,
    Any,
    Not,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x86() -> TargetFacts {
        facts_for("x86_64")
    }

    #[test]
    fn bare_idents() {
        assert!(spec_matches("cfg(unix)", &x86()));
        assert!(!spec_matches("cfg(windows)", &x86()));
        // Custom / unknown idents evaluate to false (unset at resolve time).
        assert!(!spec_matches("cfg(rustix_use_libc)", &x86()));
        assert!(!spec_matches("cfg(miri)", &x86()));
    }

    #[test]
    fn key_value_predicates() {
        assert!(spec_matches(r#"cfg(target_os = "linux")"#, &x86()));
        assert!(spec_matches(r#"cfg(target_arch = "x86_64")"#, &x86()));
        assert!(!spec_matches(r#"cfg(target_os = "windows")"#, &x86()));
        assert!(spec_matches(r#"cfg(target_pointer_width = "64")"#, &x86()));
        assert!(!spec_matches(r#"cfg(target_env = "musl")"#, &x86()));
        // Unknown key -> false.
        assert!(!spec_matches(r#"cfg(target_bogus = "x")"#, &x86()));
    }

    #[test]
    fn combinators() {
        assert!(spec_matches(r#"cfg(all(unix, target_os = "linux"))"#, &x86()));
        assert!(!spec_matches(r#"cfg(all(unix, windows))"#, &x86()));
        assert!(spec_matches(r#"cfg(any(windows, unix))"#, &x86()));
        assert!(!spec_matches(r#"cfg(any(windows, target_os = "wasi"))"#, &x86()));
        assert!(spec_matches(r#"cfg(not(windows))"#, &x86()));
        assert!(!spec_matches(r#"cfg(not(unix))"#, &x86()));
    }

    #[test]
    fn explicit_triple() {
        assert!(spec_matches("x86_64-unknown-linux-gnu", &x86()));
        assert!(!spec_matches("aarch64-linux-android", &x86()));
    }

    #[test]
    fn errno_unix_libc() {
        // errno's real spec.
        assert!(spec_matches(r#"cfg(unix)"#, &x86()));
        assert!(!spec_matches(r#"cfg(target_os = "hermit")"#, &x86()));
    }

    #[test]
    fn cpufeatures_aarch64_only_libc_not_selected() {
        assert!(!spec_matches(
            r#"cfg(all(target_arch = "aarch64", target_os = "linux"))"#,
            &x86()
        ));
    }

    #[test]
    fn rustix_asm_backend_selects_linux_raw_sys() {
        // rustix's asm-capable-linux condition (custom idents unset): selects
        // linux-raw-sys on x86_64-linux.
        let spec = r#"cfg(all(not(rustix_use_libc), not(miri), target_os = "linux", any(target_endian = "little", target_arch = "s390x"), any(target_arch = "arm", all(target_arch = "aarch64", target_pointer_width = "64"), target_arch = "riscv64", target_arch = "x86", all(target_arch = "x86_64", target_pointer_width = "64"))))"#;
        assert!(spec_matches(spec, &x86()));
    }

    #[test]
    fn rustix_fallback_libc_branch_not_selected_on_x86_64() {
        // The "use libc OR not-asm-capable" branch is false on x86_64.
        let spec = r#"cfg(all(any(target_os = "android", target_os = "linux"), any(rustix_use_libc, miri, not(all(target_os = "linux", any(target_endian = "little", target_arch = "s390x"), any(all(target_arch = "x86_64", target_pointer_width = "64")))))))"#;
        assert!(!spec_matches(spec, &x86()));
    }

    #[test]
    fn malformed_list_members_terminate_false() {
        assert!(!spec_matches(r#"cfg(all(unix, "x"))"#, &x86()));
        assert!(!spec_matches(r#"cfg(any(a = = "b"))"#, &x86()));
        assert!(!spec_matches("cfg(all(=))", &x86()));
        assert!(!spec_matches("cfg(not(=))", &x86()));
        assert!(!spec_matches(r#"cfg(any(unix, "x"))"#, &x86()));
    }

    #[test]
    fn hostile_inputs_terminate_false() {
        for spec in [
            r#"cfg(target_os = "linux)"#,
            "cfg(!unix)",
            "cfg(unix & windows)",
            "cfg()",
            "cfg(all(unix)",
            "cfg(all(unix)))",
            "cfg())(",
            "cfg(\u{e9}t\u{e9})",
            "cfg(\u{1f600})",
            "cfg(,,,)",
            "cfg(=)",
        ] {
            assert!(!spec_matches(spec, &x86()), "{spec}");
        }
    }

    #[test]
    fn deep_nesting_is_capped() {
        let ok = format!("cfg({}unix{})", "all(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
        assert!(spec_matches(&ok, &x86()));
        let over = format!("cfg({}unix{})", "all(".repeat(MAX_DEPTH + 1), ")".repeat(MAX_DEPTH + 1));
        assert!(!spec_matches(&over, &x86()));
        let n = 100_000;
        let deep = format!("cfg({}unix{})", "any(".repeat(n), ")".repeat(n));
        assert!(!spec_matches(&deep, &x86()));
    }
}
