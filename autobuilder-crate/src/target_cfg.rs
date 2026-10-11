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

use std::collections::BTreeSet;

/// `rustc 1.99.0 --print cfg --target x86_64-unknown-linux-gnu -C opt-level=2`;
/// the opt-level is [`crate::plan::OPT_LEVEL`], so `debug_assertions` is off.
/// 1.98.1 printed these same 23 facts, so that epoch moved no cfg fact.
const X86_64_LINUX_GNU: &[&str] = &[
    "panic=\"unwind\"",
    "target_abi=\"\"",
    "target_arch=\"x86_64\"",
    "target_endian=\"little\"",
    "target_env=\"gnu\"",
    "target_family=\"unix\"",
    "target_feature=\"fxsr\"",
    "target_feature=\"sse\"",
    "target_feature=\"sse2\"",
    "target_has_atomic=\"16\"",
    "target_has_atomic=\"32\"",
    "target_has_atomic=\"64\"",
    "target_has_atomic=\"8\"",
    "target_has_atomic=\"ptr\"",
    "target_has_atomic_primitive_alignment=\"16\"",
    "target_has_atomic_primitive_alignment=\"32\"",
    "target_has_atomic_primitive_alignment=\"64\"",
    "target_has_atomic_primitive_alignment=\"8\"",
    "target_has_atomic_primitive_alignment=\"ptr\"",
    "target_os=\"linux\"",
    "target_pointer_width=\"64\"",
    "target_vendor=\"unknown\"",
    "unix",
];

/// Built-in cfg facts for a build target. A key may hold several values
/// (`target_feature`, `target_has_atomic`).
#[derive(Debug, Clone)]
pub struct TargetFacts {
    triple: String,
    keys: BTreeSet<(String, String)>,
    flags: BTreeSet<String>,
}

impl TargetFacts {
    fn ident(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
    fn key(&self, key: &str, val: &str) -> bool {
        self.keys.contains(&(key.to_string(), val.to_string()))
    }
    fn from_print_cfg(triple: String, lines: &[&str]) -> TargetFacts {
        let mut keys = BTreeSet::new();
        let mut flags = BTreeSet::new();
        for line in lines {
            match line.split_once('=') {
                Some((k, v)) => {
                    keys.insert((k.to_string(), v.trim_matches('"').to_string()));
                }
                None => {
                    flags.insert(line.to_string());
                }
            }
        }
        TargetFacts { triple, keys, flags }
    }
}

/// Built-in cfg facts for an Ur Project arch: x86_64 from the captured
/// `rustc --print cfg` table; any other arch gets the 64-bit little-endian
/// linux-gnu base shape under its own arch string (aarch64 is deferred).
pub fn facts_for(arch: &str) -> TargetFacts {
    let triple = format!("{arch}-unknown-linux-gnu");
    if arch == "x86_64" {
        return TargetFacts::from_print_cfg(triple, X86_64_LINUX_GNU);
    }
    let arch_line = format!("target_arch=\"{arch}\"");
    let lines = [
        arch_line.as_str(),
        "target_os=\"linux\"",
        "target_family=\"unix\"",
        "target_env=\"gnu\"",
        "target_vendor=\"unknown\"",
        "target_pointer_width=\"64\"",
        "target_endian=\"little\"",
        "unix",
    ];
    TargetFacts::from_print_cfg(triple, &lines)
}

/// Does a `[target.<spec>]` table apply to this target? A `cfg(...)` spec is
/// parsed and evaluated; anything else is matched literally as a target triple.
pub fn spec_matches(spec: &str, facts: &TargetFacts) -> bool {
    let spec = spec.trim();
    match spec.strip_prefix("cfg(").and_then(|s| s.strip_suffix(')')) {
        Some(inner) => {
            let toks = tokenize(inner);
            let mut it = toks.iter().peekable();
            // A well-formed cfg consumes all tokens; trailing junk -> no match.
            matches!(it.next(), Some(Tok::Ident(name)) if eval(name, &mut it, facts, 0) == Some(true))
                && it.next().is_none()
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

type Toks<'a> = std::iter::Peekable<std::slice::Iter<'a, Tok>>;

/// Evaluate the cfg expression headed by the already-consumed ident `name`.
/// `None` is malformed input, which fails the whole spec. Every list member
/// is consumed before it is evaluated, so the walk always moves forward.
fn eval(name: &str, toks: &mut Toks, facts: &TargetFacts, depth: usize) -> Option<bool> {
    if depth > MAX_DEPTH {
        return None;
    }
    match toks.peek() {
        // `all(...)` / `any(...)` / `not(...)` / unknown-fn(...)
        Some(Tok::Open) => {
            toks.next();
            let combine = match name {
                "all" => Combine::All,
                "any" => Combine::Any,
                "not" => Combine::Not,
                _ => Combine::Unknown,
            };
            let mut acc = matches!(combine, Combine::All);
            let mut first = true;
            loop {
                match toks.next()? {
                    Tok::Close => break,
                    Tok::Comma => {}
                    Tok::Ident(member) => {
                        let v = eval(member, toks, facts, depth + 1)?;
                        match combine {
                            Combine::All => acc = acc && v,
                            Combine::Any => acc = acc || v,
                            Combine::Not => acc = !v,
                            Combine::Unknown => acc = false,
                        }
                        first = false;
                    }
                    _ => return None,
                }
            }
            // `not()` with no operand, or an empty list, is not a real cfg.
            if first && matches!(combine, Combine::Not) {
                return Some(false);
            }
            Some(acc)
        }
        // `key = "value"`
        Some(Tok::Eq) => {
            toks.next();
            match toks.next_if(|t| matches!(t, Tok::Str(_))) {
                Some(Tok::Str(val)) => Some(facts.key(name, val)),
                _ => Some(false),
            }
        }
        // bare ident (`unix`, ...); cargo reads `true`/`false` as literals
        _ => match name {
            "true" => Some(true),
            "false" => Some(false),
            _ => Some(facts.ident(name)),
        },
    }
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
    fn boolean_literals_evaluate_like_cargo() {
        let t = x86();
        assert!(spec_matches("cfg(true)", &t));
        assert!(spec_matches("cfg(all(unix, true))", &t));
        assert!(spec_matches("cfg(any(windows, true))", &t));
        assert!(!spec_matches("cfg(not(true))", &t));
        assert!(!spec_matches("cfg(false)", &t));
        assert!(spec_matches("cfg(not(false))", &t));
        assert!(!spec_matches("cfg(all(unix, false))", &t));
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
    fn list_walk_over_real_specs() {
        for spec in [
            r#"cfg(all(target_os = "linux", not(target_env = "musl")))"#,
            r#"cfg(any(windows, unix,))"#,
            r#"cfg(all(unix, target_pointer_width = "64",))"#,
            r#"cfg(not(not(unix)))"#,
            r#"cfg(any(target_os = "macos", all(unix, not(any(windows, target_os = "wasi")))))"#,
            "cfg(all())",
        ] {
            assert!(spec_matches(spec, &x86()), "{spec}");
        }
        for spec in [
            r#"cfg(all(target_os = "linux", not(target_env = "gnu")))"#,
            r#"cfg(all(unix, windows,))"#,
            r#"cfg(not(not(windows)))"#,
            "cfg(any())",
            "cfg(not())",
            "cfg(foo(unix))",
            "cfg(foo())",
            r#"cfg(all(unix, target_os = ))"#,
            r#"cfg(all(unix, target_os = "linux""#,
            "cfg(all(unix, (unix)))",
            "cfg(any(unix, =))",
            "cfg(not(unix) unix)",
        ] {
            assert!(!spec_matches(spec, &x86()), "{spec}");
        }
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
    fn multi_valued_builtin_facts() {
        for spec in [
            r#"cfg(target_has_atomic = "ptr")"#,
            r#"cfg(target_has_atomic = "64")"#,
            r#"cfg(target_has_atomic = "8")"#,
            r#"cfg(target_feature = "sse2")"#,
            r#"cfg(target_feature = "fxsr")"#,
            r#"cfg(panic = "unwind")"#,
            r#"cfg(target_abi = "")"#,
        ] {
            assert!(spec_matches(spec, &x86()), "{spec}");
        }
        for spec in [
            r#"cfg(not(target_has_atomic = "ptr"))"#,
            r#"cfg(target_has_atomic = "128")"#,
            r#"cfg(target_feature = "avx2")"#,
            r#"cfg(panic = "abort")"#,
            "cfg(debug_assertions)",
            "cfg(target_thread_local)",
            "cfg(windows)",
        ] {
            assert!(!spec_matches(spec, &x86()), "{spec}");
        }
    }

    #[test]
    fn other_arches_keep_the_base_shape() {
        let a = facts_for("aarch64");
        assert!(spec_matches(r#"cfg(all(unix, target_arch = "aarch64", target_os = "linux"))"#, &a));
        assert!(spec_matches("aarch64-unknown-linux-gnu", &a));
        assert!(!spec_matches(r#"cfg(target_feature = "sse2")"#, &a));
    }

    #[test]
    fn x86_64_table_matches_the_live_rustc() {
        let out = std::process::Command::new("rustc")
            .args(["--print", "cfg", "--target", "x86_64-unknown-linux-gnu", "-C"])
            .arg(format!("opt-level={}", crate::plan::OPT_LEVEL))
            .output();
        let Some(out) = out.ok().filter(|o| o.status.success()) else {
            eprintln!("rustc unavailable; table drift not checked");
            return;
        };
        let live: BTreeSet<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let table: BTreeSet<String> = X86_64_LINUX_GNU.iter().map(|s| s.to_string()).collect();
        assert_eq!(table, live, "rustc --print cfg drifted from X86_64_LINUX_GNU");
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
