//! The Lua substrate for per-recipe version logic.
//!
//! Three per-recipe knobs whose logic does not generalize run here as Lua
//! in the workspace's sealed `pkg-lua` sandbox (no `io`/`os`/`load`/`pcall`,
//! memory + instruction caps): a **track predicate** (bump membership --
//! gnupg stable-on-even-minor), a **transform** (version pack/unpack --
//! sqlite's packed url encoding), and a **line projection** (the branch a
//! version belongs to, for CVE tiering -- curl's single track).
//!
//! Every snippet is evaluated against a `v` table built from the
//! (normalized, tag-prefix-stripped) input version:
//!
//!   - `v.major`, `v.minor`, `v.patch` -- the leading numeric components
//!     as integers, or `nil` past the version's length
//!   - `v[1]`, `v[2]`, ... `v.n` -- every leading numeric component
//!   - `v.raw` -- the normalized dotted string
//!
//! A predicate returns a boolean; a transform returns a string; a line
//! returns one or more values (a typed tuple). A snippet that raises, loops
//! past the instruction cap, or returns no value surfaces as an error to
//! the caller, never a silent skip.

use std::cell::RefCell;
use std::rc::Rc;

use pkg_lua::LuaSandbox;

use crate::line::LineAtom;
use crate::normalize;

const MEMORY_CAP: usize = 8 * 1024 * 1024;
const INSTRUCTION_CAP: u64 = 200_000;

/// Compile-check a snippet as a function body without running it, so a
/// syntax error is caught when the track/transform/line is assigned rather
/// than on the first use. `Err` is a human-readable reason.
pub fn validate(src: &str) -> Result<(), String> {
    if src.trim().is_empty() {
        return Err("lua snippet is empty".into());
    }
    let mut sb = sandbox()?;
    // The chunk-level copy ends at EOF, so a stray `end` cannot close the wrapper early.
    for probe in [wrap(src), format!("do return end\n{src}\n")] {
        match sb.run(&probe) {
            Ok(()) => {}
            Err(pkg_lua::Error::Syntax) => return Err(format!("not valid Lua: {src:?}")),
            Err(e) => return Err(format!("lua snippet failed to compile: {e:?}")),
        }
    }
    Ok(())
}

fn wrap(src: &str) -> String {
    format!("local __f = function()\n{src}\nend\n")
}

/// Evaluate `src` as a predicate over the version parsed from `raw`.
/// `Ok(true)`/`Ok(false)` is on/off the series; `Err` is a snippet error.
pub fn eval_predicate(src: &str, raw: &str) -> Result<bool, String> {
    let out: Rc<RefCell<Option<bool>>> = Rc::new(RefCell::new(None));
    let mut sb = sandbox()?;
    {
        let out = out.clone();
        sb.register("__result", move |ctx| {
            *out.borrow_mut() = Some(ctx.arg_integer(1).unwrap_or(0) != 0);
            Ok(0)
        })
        .map_err(|e| format!("lua sandbox: {e:?}"))?;
    }
    let program = format!(
        "{}{}__result(__f() and 1 or 0)\n",
        build_v(raw),
        wrap(src)
    );
    run(&mut sb, &program)?;
    out.borrow_mut()
        .take()
        .ok_or_else(|| "predicate produced no result".to_string())
}

/// Evaluate `src` as a transform returning a string, over the version
/// parsed from `input`. Used for version pack (dotted -> packed) and unpack
/// (packed -> dotted).
pub fn eval_transform(src: &str, input: &str) -> Result<String, String> {
    let out: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let mut sb = sandbox()?;
    {
        let out = out.clone();
        sb.register("__result", move |ctx| {
            let s = ctx
                .arg_string(1)
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            *out.borrow_mut() = Some(s);
            Ok(0)
        })
        .map_err(|e| format!("lua sandbox: {e:?}"))?;
    }
    let program = format!(
        "{}{}__result(tostring(__f()))\n",
        build_v(input),
        wrap(src)
    );
    run(&mut sb, &program)?;
    out.borrow_mut()
        .take()
        .ok_or_else(|| "transform produced no result".to_string())
}

/// Evaluate `src` as a line projection over the version parsed from `raw`,
/// returning the tuple of values it produced as typed atoms. `return
/// v.major, v.minor` yields `[Int(3), Int(5)]`. A value that reads as an
/// integer becomes [`LineAtom::Int`]; otherwise its string form is
/// [`LineAtom::Text`]. Trailing `nil`s (a `v.minor` that ran off the end of
/// a short version) are trimmed, so `return v.major, v.minor` on `"8"`
/// yields `[Int(8)]`. An interior `nil` (a gap between values) or an empty
/// result is an error.
pub fn eval_line(src: &str, raw: &str) -> Result<Vec<LineAtom>, String> {
    let out: Rc<RefCell<Option<Vec<Option<LineAtom>>>>> = Rc::new(RefCell::new(None));
    let mut sb = sandbox()?;
    {
        let out = out.clone();
        sb.register("__result", move |ctx| {
            let n = ctx.arg_count();
            let mut atoms = Vec::with_capacity(n.max(0) as usize);
            for i in 1..=n {
                // A value that coerces to an integer is Int; a stringable
                // value (including a number-as-string) is Text; nil / other
                // is None (trimmed or rejected by the caller).
                if let Some(v) = ctx.arg_integer(i) {
                    atoms.push(Some(LineAtom::Int(v)));
                } else if let Some(b) = ctx.arg_string(i) {
                    atoms.push(Some(LineAtom::Text(String::from_utf8_lossy(b).into_owned())));
                } else {
                    atoms.push(None);
                }
            }
            *out.borrow_mut() = Some(atoms);
            Ok(0)
        })
        .map_err(|e| format!("lua sandbox: {e:?}"))?;
    }
    let program = format!(
        "{}{}__result(__f())\n",
        build_v(raw),
        wrap(src)
    );
    run(&mut sb, &program)?;
    let mut atoms = out
        .borrow_mut()
        .take()
        .ok_or_else(|| "line produced no result".to_string())?;
    while matches!(atoms.last(), Some(None)) {
        atoms.pop();
    }
    if atoms.is_empty() {
        return Err("line snippet returned no value".to_string());
    }
    if atoms.iter().any(Option::is_none) {
        return Err("line snippet returned a nil between values".to_string());
    }
    Ok(atoms.into_iter().flatten().collect())
}

fn sandbox() -> Result<LuaSandbox, String> {
    let mut sb = LuaSandbox::create(MEMORY_CAP, INSTRUCTION_CAP)
        .map_err(|e| format!("lua sandbox create: {e:?}"))?;
    sb.open_safe_stdlib()
        .map_err(|e| format!("lua sandbox stdlib: {e:?}"))?;
    Ok(sb)
}

fn run(sb: &mut LuaSandbox, program: &str) -> Result<(), String> {
    sb.run(program).map_err(|e| match e {
        pkg_lua::Error::Syntax => "snippet is not valid Lua".to_string(),
        pkg_lua::Error::Runtime => "snippet raised an error".to_string(),
        pkg_lua::Error::InstructionLimit => "snippet exceeded the instruction cap".to_string(),
        pkg_lua::Error::MemoryDuringRun => "snippet exceeded the memory cap".to_string(),
        other => format!("snippet evaluation failed: {other:?}"),
    })
}

/// Emit the Lua preamble that binds the `v` table for `raw`.
fn build_v(raw: &str) -> String {
    let dotted = normalize(raw);
    let comps: Vec<u64> = dotted
        .split('.')
        .map(|s| s.parse::<u64>())
        .take_while(|r| r.is_ok())
        .filter_map(|r| r.ok())
        .collect();
    let mut s = String::from("local v = {}\n");
    for (i, c) in comps.iter().enumerate() {
        s.push_str(&format!("v[{}] = {}\n", i + 1, c));
    }
    s.push_str(&format!("v.n = {}\n", comps.len()));
    let comp = |i: usize| {
        comps
            .get(i)
            .map(|c| c.to_string())
            .unwrap_or_else(|| "nil".to_string())
    };
    s.push_str(&format!("v.major = {}\n", comp(0)));
    s.push_str(&format!("v.minor = {}\n", comp(1)));
    s.push_str(&format!("v.patch = {}\n", comp(2)));
    s.push_str(&format!("v.raw = {}\n", lua_string(&dotted)));
    s
}

/// A double-quoted Lua string literal with the metacharacters escaped.
fn lua_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predicate_pins_a_major() {
        assert!(eval_predicate("return v.major == 21", "21.1.8").unwrap());
        assert!(!eval_predicate("return v.major == 21", "22.1.8").unwrap());
        assert!(eval_predicate("return v.major == 2", "v2.4.9").unwrap());
        assert!(eval_predicate("return v.minor == 12", "libnl3_12_0").unwrap());
    }

    #[test]
    fn predicate_even_minor_splits_stable_from_dev() {
        let src = "return v.minor % 2 == 0";
        assert!(eval_predicate(src, "2.4.9").unwrap());
        assert!(!eval_predicate(src, "2.5.20").unwrap());
    }

    #[test]
    fn transform_packs_and_unpacks_sqlite() {
        let pack = "return string.format('%d%02d%02d00', v.major, v.minor, v.patch)";
        assert_eq!(eval_transform(pack, "3.53.3").unwrap(), "3530300");
        let unpack =
            "local n = v.major\nreturn string.format('%d.%d.%d', n // 1000000, (n // 10000) % 100, (n // 100) % 100)";
        assert_eq!(eval_transform(unpack, "3530300").unwrap(), "3.53.3");
    }

    #[test]
    fn line_default_is_major_minor_tuple() {
        assert_eq!(
            eval_line("return v.major, v.minor", "3.5.7").unwrap(),
            vec![LineAtom::Int(3), LineAtom::Int(5)]
        );
        // openssl branches split.
        assert_ne!(
            eval_line("return v.major, v.minor", "3.6.2").unwrap(),
            eval_line("return v.major, v.minor", "3.5.7").unwrap()
        );
    }

    #[test]
    fn line_trailing_nil_is_trimmed() {
        // "8" has no minor -> v.minor is nil -> [Int(8)], not [Int(8), nil].
        assert_eq!(
            eval_line("return v.major, v.minor", "8").unwrap(),
            vec![LineAtom::Int(8)]
        );
    }

    #[test]
    fn line_single_major_collapses_a_track() {
        // curl single-track: 8.20 and 8.21 share the line.
        assert_eq!(
            eval_line("return v.major", "8.20.0").unwrap(),
            eval_line("return v.major", "8.21.0").unwrap()
        );
    }

    #[test]
    fn line_named_and_mixed_atoms() {
        assert_eq!(
            eval_line("return \"lts\", v.major", "6.12.0").unwrap(),
            vec![LineAtom::Text("lts".into()), LineAtom::Int(6)]
        );
    }

    #[test]
    fn line_empty_result_errors() {
        assert!(eval_line("return", "1.2.3").is_err());
        // A too-short version whose only component is nil.
        assert!(eval_line("return v.minor", "8").is_err());
    }

    #[test]
    fn syntax_error_is_caught_by_validate() {
        assert!(validate("return v.major ==").is_err());
        assert!(validate("").is_err());
        assert!(validate("return v.major == 3").is_ok());
    }

    #[test]
    fn validate_refuses_a_snippet_that_closes_the_wrapper() {
        assert!(validate("return 1 end local x = function()").is_err());
        assert!(validate("return ...").is_err());
        assert!(validate("local x = 1 -- trailing comment").is_ok());
    }

    #[test]
    fn runtime_error_surfaces_not_silent() {
        assert!(eval_predicate("return v.nope.deeper", "1.2.3").is_err());
    }
}
