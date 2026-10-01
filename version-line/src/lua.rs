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

use std::fmt::Write;

use pkg_lua::{LuaContext, LuaSandbox};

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
/// Anything but a boolean is an error: Lua truthiness made `return 0` mean
/// "every version" and a fall-through `nil` a silent off-track.
pub fn eval_predicate(src: &str, raw: &str) -> Result<bool, String> {
    let call = "(function(r) if type(r) ~= 'boolean' then return -1 end return r and 1 or 0 end)(__f())";
    match eval(src, raw, call, "predicate", |ctx| ctx.arg_integer(1).unwrap_or(-1))? {
        1 => Ok(true),
        0 => Ok(false),
        _ => Err(format!("track predicate must return true or false for {raw:?}: {src:?}")),
    }
}

/// Evaluate `src` as a transform returning a string, over the version
/// parsed from `input`. Used for version pack (dotted -> packed) and unpack
/// (packed -> dotted).
pub fn eval_transform(src: &str, input: &str) -> Result<String, String> {
    eval(src, input, "__f()", "transform", |ctx| {
        ctx.arg_string(1).map(|b| String::from_utf8_lossy(b).into_owned())
    })?
    .ok_or_else(|| format!("transform must return a string or number for {input:?}: {src:?}"))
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
    let mut atoms = eval(src, raw, "__f()", "line", |ctx| {
        (1..=ctx.arg_count())
            .map(|i| {
                // An integer-coercible value is Int, a stringable one Text, nil / other None.
                ctx.arg_integer(i).map(LineAtom::Int).or_else(|| {
                    ctx.arg_string(i)
                        .map(|b| LineAtom::Text(String::from_utf8_lossy(b).into_owned()))
                })
            })
            .collect::<Vec<_>>()
    })?;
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

fn eval<T: 'static>(
    src: &str,
    raw: &str,
    call: &str,
    what: &str,
    read: impl Fn(&LuaContext<'_>) -> T + 'static,
) -> Result<T, String> {
    let out: Rc<RefCell<Option<T>>> = Rc::new(RefCell::new(None));
    let mut sb = sandbox()?;
    let sink = out.clone();
    sb.register("__result", move |ctx| {
        *sink.borrow_mut() = Some(read(ctx));
        Ok(0)
    })
    .map_err(|e| format!("lua sandbox: {e:?}"))?;
    run(&mut sb, &format!("{}{}__result({call})\n", build_v(raw), wrap(src)))?;
    out.borrow_mut()
        .take()
        .ok_or_else(|| format!("{what} produced no result"))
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
    // Unlike compare's tokenizer this stops at the first non-integer component: 10.3p1 has no minor.
    let comps: Vec<u64> = dotted.split('.').map_while(|s| s.parse().ok()).collect();
    let comp = |i: usize| comps.get(i).map_or("nil".to_string(), u64::to_string);
    let mut s = String::from("local v = {}\n");
    for (i, c) in comps.iter().enumerate() {
        let _ = writeln!(s, "v[{}] = {c}", i + 1);
    }
    let _ = writeln!(
        s,
        "v.n = {}\nv.major = {}\nv.minor = {}\nv.patch = {}\nv.raw = {}",
        comps.len(),
        comp(0),
        comp(1),
        comp(2),
        lua_string(&dotted)
    );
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
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\{:03}", c as u8);
            }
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
    fn line_interior_nil_and_odd_values() {
        assert_eq!(
            eval_line("return v.major, nil, v.patch", "1.2.3").unwrap_err(),
            "line snippet returned a nil between values"
        );
        assert_eq!(eval_line("return {}", "1").unwrap_err(), "line snippet returned no value");
        assert_eq!(eval_line("return 1.5", "1").unwrap(), vec![LineAtom::Text("1.5".into())]);
    }

    #[test]
    fn transform_must_return_a_string_or_number() {
        for src in ["return", "return nil", "return true", "return {}"] {
            let e = eval_transform(src, "1").unwrap_err();
            assert!(e.contains("must return a string or number"), "{src}: {e}");
        }
        assert_eq!(eval_transform("return v.major * 100", "3").unwrap(), "300");
    }

    #[test]
    fn predicate_must_return_a_boolean() {
        assert!(eval_predicate("return true", "1.0").unwrap());
        assert!(!eval_predicate("return false", "1.0").unwrap());
        for src in ["return", "return 0", "return v.major", "return nil", "if v.major == 21 then return true end"] {
            let e = eval_predicate(src, "22.1").unwrap_err();
            assert!(e.contains("must return true or false"), "{src}: {e}");
        }
        assert!(eval_predicate("if v.major == 21 then return true end", "21.1").unwrap());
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
    fn lua_string_escapes_every_metacharacter() {
        assert_eq!(lua_string("plain"), "\"plain\"");
        assert_eq!(lua_string("a\"b\\c\nd\re"), "\"a\\\"b\\\\c\\nd\\re\"");
    }

    #[test]
    fn raw_tag_round_trips_through_v_raw() {
        for tag in ["a\"b", "x\\y", "a\nb", "a\rb", "1.2\"] = 1 --", "1\"; __result('pwned') --"] {
            assert_eq!(eval_transform("return v.raw", tag).unwrap(), tag);
        }
        assert!(!eval_predicate("return false", "1\"; __result(1) --").unwrap());
    }

    #[test]
    fn control_bytes_including_nul_round_trip() {
        assert_eq!(lua_string("a\0b\x7f"), "\"a\\000b\\127\"");
        for tag in ["a\"b\\c\nd\re\0f", "\x01\t9\0", "1.0\"); os.exit() --"] {
            assert_eq!(eval_transform("return v.raw", tag).unwrap(), tag);
        }
    }

    #[test]
    fn sandbox_caps_and_sealed_stdlib_surface_as_errors() {
        assert_eq!(
            eval_predicate("while true do end", "1.2.3").unwrap_err(),
            "snippet exceeded the instruction cap"
        );
        assert_eq!(
            eval_transform("return string.rep('x', 1 << 30)", "1").unwrap_err(),
            "snippet exceeded the memory cap"
        );
        for src in [
            "return os.execute('true')",
            "return io.open('/etc/passwd')",
            "return load('return 1')()",
            "return require('os')",
        ] {
            assert_eq!(eval_predicate(src, "1").unwrap_err(), "snippet raised an error", "{src}");
        }
    }

    #[test]
    fn runtime_error_surfaces_not_silent() {
        assert!(eval_predicate("return v.nope.deeper", "1.2.3").is_err());
    }
}
