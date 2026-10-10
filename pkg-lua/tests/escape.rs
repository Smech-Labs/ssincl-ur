//! Sandbox-escape suite for `LuaSandbox`.
//!
//! Per `docs/components/pkg-lua.md` the sandbox starts with an empty
//! global environment: every name historically reachable through
//! `luaL_openlibs` (`io`, `os`, `debug`, `package`, `require`,
//! `loadfile`, `dofile`, `load`, the stdlib tables, and the base-lib
//! helpers like `print` / `pcall` / `error`) must resolve to nil from
//! script land. This suite exercises that empirically against a real
//! lua VM -- there is no way to mock it.
//!
//! Test pattern: each script binds the candidate name to a local and
//! then crashes itself with `(nil)()` (which the VM raises as a
//! runtime error -- LUA_ERRRUN, no stdlib needed) if the local is
//! non-nil. The test asserts the script ran to completion. A pass
//! means the name was nil from script land; a fail means the name
//! was reachable, which would indicate a real escape route.

use pkg_lua::{Error, LuaSandbox};

const ONE_MIB: usize = 1 << 20;
const ONE_BILLION: u64 = 1 << 30;

fn fresh_sandbox() -> LuaSandbox {
    LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create")
}

fn assert_global_unreachable(name: &str) {
    let mut sb = fresh_sandbox();
    let src = format!("local f = {name}; if f ~= nil then (nil)() end");
    match sb.run(&src) {
        Ok(()) => {}
        Err(e) => panic!(
            "global `{name}` appears reachable from script land: {e:?}\n\
             script: {src}"
        ),
    }
}

fn assert_globals_unreachable(names: &[&str]) {
    for name in names {
        assert_global_unreachable(name);
    }
}

#[test]
fn spec_named_escape_routes_are_unreachable() {
    // Names called out explicitly in docs/components/pkg-lua.md's
    // "Key invariants" section.
    assert_globals_unreachable(&[
        "io", "os", "debug", "package",
        "require", "loadfile", "dofile", "load",
    ]);
}

#[test]
fn lua_5_1_compat_names_are_unreachable() {
    // 5.1-era globals that no longer exist in 5.4 but should not be
    // smuggled back in by any opened-library side effect.
    assert_globals_unreachable(&["loadstring", "getfenv", "setfenv", "module"]);
}

#[test]
fn compiled_but_not_opened_stdlibs_are_unreachable() {
    // build.rs compiles lbaselib/lcorolib/lmathlib/lstrlib/ltablib/
    // lutf8lib into the static archive, but `LuaSandbox::create`
    // never calls their `luaopen_*` entry points, so the matching
    // globals are nil at script startup.
    assert_globals_unreachable(&[
        "string", "math", "table", "utf8", "coroutine",
    ]);
}

#[test]
fn base_library_helpers_are_unreachable() {
    // lbaselib provides these in regular lua; we never open it.
    assert_globals_unreachable(&[
        "print", "error", "assert", "pcall", "xpcall",
        "select", "tostring", "tonumber", "type",
        "rawget", "rawset", "rawequal", "rawlen",
        "setmetatable", "getmetatable",
        "pairs", "ipairs", "next",
        "collectgarbage",
    ]);
}

#[test]
fn globals_table_alias_underscore_g_is_nil() {
    // _G is set by lbaselib's openlib (`lua_pushglobaltable; setglobal`).
    // Without lbaselib opened, there is no script-side handle named _G
    // to enumerate or walk the globals table.
    assert_global_unreachable("_G");
}

#[test]
fn string_metatable_is_not_installed() {
    // luaopen_string installs a metatable on the string type so that
    // `("abc"):upper()` dispatches to `string.upper`. We never open
    // lstrlib, so the metatable is absent and method-call syntax on
    // a string is "attempt to index a string value" -- a clean
    // runtime error, not a smuggled stdlib call.
    let mut sb = fresh_sandbox();
    let err = sb.run("return (\"abc\"):upper()").unwrap_err();
    assert!(
        matches!(err, Error::Runtime(_)),
        "expected Error::Runtime for string method dispatch with no metatable, got {err:?}"
    );
}

#[test]
fn env_upvalue_holds_only_lua_side_state() {
    // _ENV is a built-in upvalue, not a global -- it exists by
    // language design and points at the globals table. This test
    // proves that table is genuinely empty for any host-relevant
    // name, and that writes go to a lua-side table with no smuggling
    // back through stdlib chains.
    let mut sb = fresh_sandbox();

    // Writes land in _ENV and are readable back through _ENV.
    sb.run("_ENV.x = 42").unwrap();
    sb.run("if _ENV.x ~= 42 then (nil)() end").unwrap();

    // Reads of host-relevant names through _ENV are still nil after
    // writes to other keys.
    for name in ["io", "os", "debug", "package",
                 "require", "loadfile", "dofile", "load",
                 "print", "_G"] {
        let src = format!("if _ENV.{name} ~= nil then (nil)() end");
        sb.run(&src).unwrap_or_else(|_| panic!("_ENV.{name} is reachable"));
    }
}

#[test]
fn each_sandbox_starts_with_a_fresh_globals_table() {
    // A previous sandbox writing into _ENV.x must not leak into a
    // fresh sandbox's _ENV.
    {
        let mut sb1 = fresh_sandbox();
        sb1.run("_ENV.leak_probe = 'should-not-survive'").unwrap();
    }
    let mut sb2 = fresh_sandbox();
    sb2.run("if _ENV.leak_probe ~= nil then (nil)() end")
        .expect("globals leaked across LuaSandbox instances");
}

#[test]
fn bytecode_loader_global_is_not_present() {
    // load() in standard lua accepts either a string or a function
    // that returns string chunks -- it is the entry point for
    // arbitrary lua bytecode injection. It lives in lbaselib and is
    // unreachable here. Verified above by name, but called out
    // separately because bytecode injection is the highest-impact
    // single escape route: a non-nil `load` would let any script
    // run any other script, including ones that try every other
    // name in this suite.
    assert_global_unreachable("load");
}
