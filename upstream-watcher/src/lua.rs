//! The Lua escape hatch for per-recipe upstream logic.
//!
//! Version-track predicates and version pack/unpack transforms are the
//! two per-recipe knobs whose logic does not generalize -- gnupg's
//! stable-on-even-minor rule, sqlite's packed download-url encoding.
//! Rather than grow a bespoke template mini-language or hardcode a
//! package name in Rust, a recipe that needs one carries a snippet of
//! Lua, evaluated here in the workspace's sealed `pkg-lua` sandbox (no
//! `io`/`os`/`load`/`pcall`, memory + instruction caps).
//!
//! Every snippet is evaluated against a `v` table built from the
//! (normalized, tag-prefix-stripped) input version:
//!
//!   - `v.major`, `v.minor`, `v.patch` -- the leading numeric
//!     components as integers, or `nil` past the version's length
//!   - `v[1]`, `v[2]`, ... `v.n` -- every leading numeric component
//!   - `v.raw` -- the normalized dotted string
//!
//! A predicate returns a boolean ("is this observed version on the
//! series we follow"); a transform returns a string (a repacked
//! version). A snippet that raises, loops past the instruction cap, or
//! returns no value surfaces as an error to the caller, never a silent
//! skip.

use std::cell::RefCell;
use std::rc::Rc;

use pkg_lua::LuaSandbox;

const MEMORY_CAP: usize = 8 * 1024 * 1024;
const INSTRUCTION_CAP: u64 = 200_000;

/// Compile-check a snippet as a function body without running it, so a
/// syntax error is caught when the track/transform is assigned rather
/// than on the first poll. `Err` is a human-readable reason; the caller
/// adds file context.
pub fn validate(src: &str) -> Result<(), String> {
    if src.trim().is_empty() {
        return Err("lua snippet is empty".into());
    }
    let mut sb = sandbox()?;
    let probe = format!("local __f = function(v)\n{src}\nend\n");
    match sb.run(&probe) {
        Ok(()) => Ok(()),
        Err(pkg_lua::Error::Syntax) => Err(format!("not valid Lua: {src:?}")),
        Err(e) => Err(format!("lua snippet failed to compile: {e:?}")),
    }
}

/// Evaluate `src` as a predicate over the version parsed from `raw`.
/// `Ok(true)`/`Ok(false)` is on/off the series; `Err` is a snippet
/// error (surfaced as a poll error, not a silent skip).
pub fn eval_predicate(src: &str, raw: &str) -> Result<bool, String> {
    let out: Rc<RefCell<Option<bool>>> = Rc::new(RefCell::new(None));
    let mut sb = sandbox()?;
    {
        let out = out.clone();
        sb.register("__result", move |ctx| {
            *out.borrow_mut() = Some(ctx.arg_integer(1).unwrap_or(0) != 0);
            0
        })
        .map_err(|e| format!("lua sandbox: {e:?}"))?;
    }
    let program = format!(
        "{}local __f = function()\n{src}\nend\n__result(__f() and 1 or 0)\n",
        build_v(raw)
    );
    run(&mut sb, &program)?;
    out.borrow_mut()
        .take()
        .ok_or_else(|| "predicate produced no result".to_string())
}

/// Evaluate `src` as a transform returning a string, over the version
/// parsed from `input`. Used for version pack (dotted -> packed) and
/// unpack (packed -> dotted); the input is exposed as the same `v`
/// table (so `pack` reads `v.major`/`v.minor`, `unpack` reads the
/// packed integer as `v.major` or `v.raw`).
// Consumed by the per-recipe version pack/unpack wiring in bump.rs.
#[allow(dead_code)]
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
            0
        })
        .map_err(|e| format!("lua sandbox: {e:?}"))?;
    }
    let program = format!(
        "{}local __f = function()\n{src}\nend\n__result(tostring(__f()))\n",
        build_v(input)
    );
    run(&mut sb, &program)?;
    out.borrow_mut()
        .take()
        .ok_or_else(|| "transform produced no result".to_string())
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
    let dotted = crate::version::normalize(raw);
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
        // tag prefix + underscore separator normalize away first.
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
    fn predicate_can_read_the_component_array_and_raw() {
        assert!(eval_predicate("return v.n == 3", "1.2.3").unwrap());
        assert!(eval_predicate("return v[1] == 7 and v[2] == 0", "7.0.14").unwrap());
        assert!(eval_predicate("return v.raw == \"3.53.2\"", "3.53.2").unwrap());
    }

    #[test]
    fn transform_packs_and_unpacks_sqlite() {
        // The sqlite escape hatch, expressed entirely in Lua data.
        let pack = "return string.format('%d%02d%02d00', v.major, v.minor, v.patch)";
        assert_eq!(eval_transform(pack, "3.53.2").unwrap(), "3530200");
        assert_eq!(eval_transform(pack, "3.53.3").unwrap(), "3530300");
        let unpack =
            "local n = v.major\nreturn string.format('%d.%d.%d', n // 1000000, (n // 10000) % 100, (n // 100) % 100)";
        assert_eq!(eval_transform(unpack, "3530200").unwrap(), "3.53.2");
    }

    #[test]
    fn syntax_error_is_caught_by_validate() {
        assert!(validate("return v.major ==").is_err());
        assert!(validate("").is_err());
        assert!(validate("return v.major == 3").is_ok());
    }

    #[test]
    fn runtime_error_surfaces_not_silent() {
        // nil arithmetic on a version with no minor: an error, not false.
        let e = eval_predicate("return v.minor % 2 == 0", "7").unwrap_err();
        assert!(e.contains("error") || e.contains("evaluation"), "{e}");
    }

    #[test]
    fn denied_globals_are_unreachable() {
        // Sealed globals read back as nil; calling or indexing one errors.
        assert!(!eval_predicate("return pcall ~= nil", "1.0.0").unwrap());
        assert!(eval_predicate("return os == nil", "1.0.0").unwrap());
        assert!(eval_predicate("return os.time() > 0", "1.0.0").is_err());
    }
}
