//! Tests for `LuaSandbox::open_safe_stdlib`.
//!
//! Verifies three classes of contract:
//!
//! 1. Every safe lib the spec calls out (`base` minus the denylist,
//!    `string`, `math`, `table`, `utf8`, `coroutine`) is reachable
//!    from script land after the call.
//! 2. Every denylisted name (`load`, `loadfile`, `dofile`, `pcall`,
//!    `xpcall`, `print`, `coroutine.resume`) is still nil even AFTER
//!    the stdlib opens.
//! 3. The two caps (memory + instruction) still fire when the stdlib
//!    is open -- including against scripts that try to use pcall to
//!    swallow the abort, which the denylist exists to prevent.
//!
//! Tests that the strict-default behaviour is unchanged live in
//! `tests/escape.rs` (run against a fresh sandbox that never calls
//! `open_safe_stdlib`).

use pkg_lua::{Error, LuaSandbox};

const ONE_MIB: usize = 1 << 20;
const ONE_BILLION: u64 = 1 << 30;

fn safe_sandbox() -> LuaSandbox {
    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.open_safe_stdlib().expect("open_safe_stdlib");
    sb
}

fn assert_reachable_after_opening(name: &str) {
    let mut sb = safe_sandbox();
    let src = format!("if {name} == nil then (nil)() end");
    sb.run(&src)
        .unwrap_or_else(|e| panic!("`{name}` not reachable after open_safe_stdlib: {e:?}"));
}

fn assert_unreachable_after_opening(name: &str) {
    let mut sb = safe_sandbox();
    // The (nil)() pattern from tests/escape.rs: crash iff the name
    // resolves to non-nil. Test passes when the name is still nil.
    let src = format!("local f = {name}; if f ~= nil then (nil)() end");
    sb.run(&src).unwrap_or_else(|e| {
        panic!("`{name}` should remain nil after open_safe_stdlib, got {e:?}")
    });
}

// ---- (1) reachable after opening ----------------------------------

#[test]
fn base_helpers_reachable_after_opening() {
    for name in [
        "assert", "error", "type", "tostring", "tonumber",
        "select", "next", "pairs", "ipairs",
        "rawget", "rawset", "rawequal", "rawlen",
        "setmetatable", "getmetatable",
        "collectgarbage",
        "_G", "_VERSION",
    ] {
        assert_reachable_after_opening(name);
    }
}

#[test]
fn string_library_reachable_after_opening() {
    // Sample a few functions: presence of the library is the load-
    // bearing fact, individual function reachability follows.
    for name in [
        "string", "string.format", "string.upper", "string.lower",
        "string.sub", "string.find", "string.gsub",
    ] {
        assert_reachable_after_opening(name);
    }
}

#[test]
fn math_library_reachable_after_opening() {
    for name in ["math", "math.max", "math.min", "math.abs", "math.floor", "math.pi"] {
        assert_reachable_after_opening(name);
    }
}

#[test]
fn table_library_reachable_after_opening() {
    for name in ["table", "table.concat", "table.insert", "table.sort", "table.unpack"] {
        assert_reachable_after_opening(name);
    }
}

#[test]
fn utf8_library_reachable_after_opening() {
    for name in ["utf8", "utf8.char", "utf8.len", "utf8.charpattern"] {
        assert_reachable_after_opening(name);
    }
}

#[test]
fn coroutine_library_reachable_after_opening() {
    for name in [
        "coroutine", "coroutine.create",
        "coroutine.yield", "coroutine.wrap", "coroutine.status",
    ] {
        assert_reachable_after_opening(name);
    }
}

// ---- (2) denylist stays nil after opening -------------------------

#[test]
fn code_loaders_remain_unreachable_after_opening() {
    // load, loadfile, dofile are nil'd back out after opening
    // lbaselib; they are the bytecode/file injection escape routes.
    assert_unreachable_after_opening("load");
    assert_unreachable_after_opening("loadfile");
    assert_unreachable_after_opening("dofile");
}

#[test]
fn pcall_and_xpcall_remain_unreachable_after_opening() {
    // pcall/xpcall would catch the instruction-cap hook's lua_error
    // and let scripts DoS the sandbox via `while true do pcall(...)
    // end`. The denylist keeps them nil even with lbaselib open.
    assert_unreachable_after_opening("pcall");
    assert_unreachable_after_opening("xpcall");
}

#[test]
fn coroutine_resume_remains_unreachable_after_opening() {
    // resume catches the instruction-cap error the way pcall does.
    assert_unreachable_after_opening("coroutine.resume");
}

#[test]
fn print_remains_unreachable_after_opening() {
    // Output is `emit_warning`'s job; print would be a parallel
    // unmediated channel.
    assert_unreachable_after_opening("print");
}

// ---- (3) caps still fire with the safe stdlib open ----------------

#[test]
fn instruction_cap_still_aborts_infinite_loop_with_stdlib_open() {
    let mut sb = LuaSandbox::create(ONE_MIB, 10_000).expect("create");
    sb.open_safe_stdlib().expect("open_safe_stdlib");
    let err = sb.run("while true do end").unwrap_err();
    assert!(matches!(err, Error::InstructionLimit), "got {err:?}");
}

#[test]
fn memory_cap_still_aborts_runaway_concat_with_stdlib_open() {
    let mut sb = LuaSandbox::create(64 * 1024, ONE_BILLION).expect("create");
    sb.open_safe_stdlib().expect("open_safe_stdlib");
    let src = r#"
        local s = "x"
        for _ = 1, 100 do s = s .. s end
    "#;
    let err = sb.run(src).unwrap_err();
    assert!(matches!(err, Error::MemoryDuringRun), "got {err:?}");
}

#[test]
fn instruction_cap_survives_a_script_that_uses_assert_in_a_loop() {
    // `assert` is reachable after open_safe_stdlib, but the
    // instruction-cap hook still fires inside the assert-using
    // script. (Assert itself doesn't catch errors -- only pcall does
    // -- so this is an everyday script shape rather than the
    // DoS-attempt shape below.)
    let mut sb = LuaSandbox::create(ONE_MIB, 20_000).expect("create");
    sb.open_safe_stdlib().expect("open_safe_stdlib");
    let err = sb
        .run("local i = 0\nwhile true do assert(i >= 0); i = i + 1 end")
        .unwrap_err();
    assert!(matches!(err, Error::InstructionLimit), "got {err:?}");
}

// ---- ergonomic smoke check ----------------------------------------

#[test]
fn string_format_and_assert_actually_work() {
    // Round-trip exercise of the most common reasons a probe would
    // want the safe stdlib: string formatting plus assertion.
    let mut sb = safe_sandbox();
    sb.run(
        "local s = string.format('%s/%d', 'pkg', 42)\n\
         assert(s == 'pkg/42', 'format failed: ' .. s)\n\
         local t = {1, 2, 3}\n\
         assert(table.concat(t, ',') == '1,2,3')\n\
         assert(math.max(1, 7, 3) == 7)",
    )
    .expect("ergonomic smoke check");
}

#[test]
fn open_safe_stdlib_with_a_tight_cap_returns_error_rather_than_aborting() {
    // Without the pcall-protected bootstrap, an allocation failure
    // inside luaL_requiref or lua_setglobal would fire lua's default
    // panic handler -- which calls `abort()` and takes the host
    // process down (SIGABRT). The protection turns it into a typed
    // Error::Memory. The load-bearing observation here is that this
    // test simply COMPLETES (no SIGABRT); the exact result variant
    // depends on how far open_safe_stdlib gets before tripping the
    // cap, but Memory is the typical outcome.
    let mut sb = LuaSandbox::create(8 * 1024, ONE_BILLION).expect("create with 8 KiB");
    let result = sb.open_safe_stdlib();
    assert!(
        result.is_err(),
        "8 KiB shouldn't be enough for the safe stdlib; got {result:?}",
    );
    assert!(
        matches!(result, Err(Error::Memory)),
        "memory cap during setup should map to Error::Memory; got {result:?}",
    );
}

#[test]
fn opening_the_stdlib_is_idempotent_within_a_sandbox() {
    // Calling twice should be harmless: luaL_requiref short-circuits
    // when _LOADED[modname] is present, and re-nilling already-nil
    // globals is a no-op.
    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.open_safe_stdlib().expect("first open");
    sb.open_safe_stdlib().expect("second open should be a no-op");
    sb.run("assert(string.upper('hi') == 'HI')").unwrap();
}

// ---- cap escapes through C-side execution ------------------------

/// Run `script` in a fresh safe sandbox on its own thread and return
/// the result once the sandbox has also been dropped. Panics if either
/// takes longer than 5 s: the shapes under test hang forever on a
/// regression rather than failing.
fn run_with_watchdog(instruction_cap: u64, script: &'static str) -> Result<(), Error> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut sb = LuaSandbox::create(ONE_MIB, instruction_cap).expect("create");
        sb.open_safe_stdlib().expect("open_safe_stdlib");
        let result = sb.run(script);
        drop(sb);
        let _ = tx.send(result);
    });
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("run or drop hung past 5 s: {script}"))
}

#[test]
fn setmetatable_refuses_a_gc_function() {
    let err = run_with_watchdog(100_000, "setmetatable({}, {__gc = function() end})").unwrap_err();
    assert!(matches!(err, Error::Runtime(_)), "got {err:?}");
}

#[test]
fn setmetatable_refuses_any_non_nil_gc_field() {
    let err = run_with_watchdog(100_000, "setmetatable({}, {__gc = true})").unwrap_err();
    assert!(matches!(err, Error::Runtime(_)), "got {err:?}");
}

#[test]
fn gc_added_after_setmetatable_never_runs() {
    run_with_watchdog(
        100_000,
        "local mt = {}\n\
         setmetatable({}, mt)\n\
         mt.__gc = function() while true do end end\n\
         collectgarbage()",
    )
    .expect("a late __gc is never registered for finalization");
}

#[test]
fn a_global_held_across_teardown_cannot_hang_drop() {
    let result = run_with_watchdog(
        100_000,
        "G = setmetatable({}, {__gc = function() while true do end end})",
    );
    assert!(matches!(result, Err(Error::Runtime(_))), "got {result:?}");
}

#[test]
fn setmetatable_still_sets_and_returns_the_table() {
    run_with_watchdog(
        100_000,
        "local t = {}\n\
         local mt = {__index = function(_, k) return k .. '!' end}\n\
         assert(setmetatable(t, mt) == t)\n\
         assert(getmetatable(t) == mt)\n\
         assert(t.x == 'x!')\n\
         assert(setmetatable(t, nil) == t and getmetatable(t) == nil)",
    )
    .expect("plain setmetatable");
}

#[test]
fn setmetatable_keeps_the_base_protection_check() {
    let err = run_with_watchdog(
        100_000,
        "local t = setmetatable({}, {__metatable = 'locked'})\n\
         setmetatable(t, {})",
    )
    .unwrap_err();
    assert!(matches!(err, Error::Runtime(_)), "got {err:?}");
}

#[test]
fn reopening_the_stdlib_does_not_rewrap_setmetatable() {
    let mut sb = safe_sandbox();
    sb.run("F = setmetatable").unwrap();
    sb.open_safe_stdlib().expect("second open");
    sb.run("assert(F == setmetatable)").expect("same function after reopening");
}

#[test]
fn instruction_cap_fires_inside_a_wrapped_coroutine() {
    let err = run_with_watchdog(
        100_000,
        "while true do coroutine.wrap(function() while true do end end)() end",
    )
    .unwrap_err();
    assert!(matches!(err, Error::InstructionLimit), "got {err:?}");
}

#[test]
fn nested_wrapped_coroutines_share_one_budget() {
    let err = run_with_watchdog(
        100_000,
        "local function nest(d)\n\
           if d == 0 then while true do end end\n\
           while true do coroutine.wrap(function() nest(d - 1) end)() end\n\
         end\n\
         nest(3)",
    )
    .unwrap_err();
    assert!(matches!(err, Error::InstructionLimit), "got {err:?}");
}

#[test]
fn backtracking_pattern_fails_instead_of_hanging() {
    for f in ["string.find", "string.match", "string.gsub"] {
        let script: &'static str = Box::leak(
            format!("{f}(string.rep('a', 300), '.-.-.-.-b', 1)").into_boxed_str(),
        );
        let err = run_with_watchdog(100_000, script).unwrap_err();
        assert!(matches!(err, Error::Runtime(_)), "{f}: got {err:?}");
    }
    let err = run_with_watchdog(
        100_000,
        "for _ in string.gmatch(string.rep('a', 300), '.-.-.-.-b') do end",
    )
    .unwrap_err();
    assert!(matches!(err, Error::Runtime(_)), "gmatch: got {err:?}");
}

#[test]
fn ordinary_patterns_are_unaffected_by_the_step_bound() {
    run_with_watchdog(
        1_000_000,
        "local s = string.rep('lib/foo.so.1 ', 20000)\n\
         local n = 0\n\
         for w in s:gmatch('%S+') do n = n + 1 end\n\
         assert(n == 20000)\n\
         assert(s:find('foo%.so%.(%d+)') == 5)\n\
         assert(select(2, s:gsub('%.so', '')) == 20000)",
    )
    .expect("linear patterns over a 260 KB subject");
}
