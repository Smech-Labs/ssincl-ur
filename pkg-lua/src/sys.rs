//! Hand-written FFI declarations for the vendored lua-5.4.7 C ABI.
//!
//! This module is the only place in `pkg-lua` where `unsafe` is
//! permitted (the crate root is `#![deny(unsafe_code)]`; this module
//! re-allows it locally). Every symbol here is a deliberate audit
//! item: it names a C entry point the safe wrappers above this layer
//! will actually call. The set grows by addition as new wrappers
//! land -- never speculatively. Declared but unused FFI is audit
//! debt with no upside.
//!
//! Type-defs mirror lua-5.4's `luaconf.h` defaults selected by our
//! `build.rs` (no `LUA_32BITS`, no `LUA_C89_NUMBERS`, no
//! `LUA_USE_WINDOWS`): `lua_Integer = long long` (i64),
//! `lua_KContext = intptr_t` (isize on this target).

#![allow(unsafe_code)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// FFI items are consumed by the safe wrappers in `sandbox` and
// `host_api`, both crate-internal, so the lint defaults flag as dead
// anything only some builds reach. Audit hygiene is preserved by keeping
// this module strictly to symbols some caller actually uses -- no
// speculative entries.
#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_longlong, c_void};

#[repr(C)]
pub struct lua_State {
    _private: [u8; 0],
}

#[repr(C)]
pub struct lua_Debug {
    _private: [u8; 0],
}

pub type lua_Integer = c_longlong;
pub type lua_KContext = isize;

pub type lua_CFunction = unsafe extern "C" fn(L: *mut lua_State) -> c_int;

pub type lua_KFunction = unsafe extern "C" fn(
    L: *mut lua_State,
    status: c_int,
    ctx: lua_KContext,
) -> c_int;

pub type lua_Alloc = unsafe extern "C" fn(
    ud: *mut c_void,
    ptr: *mut c_void,
    osize: usize,
    nsize: usize,
) -> *mut c_void;

pub type lua_Hook = unsafe extern "C" fn(L: *mut lua_State, ar: *mut lua_Debug);

pub const LUA_OK: c_int = 0;
pub const LUA_ERRRUN: c_int = 2;
pub const LUA_ERRSYNTAX: c_int = 3;
pub const LUA_ERRMEM: c_int = 4;
pub const LUA_MULTRET: c_int = -1;

// Type tags returned by `lua_type` / `lua_getfield`.
pub const LUA_TNONE: c_int = -1;
pub const LUA_TNIL: c_int = 0;
pub const LUA_TBOOLEAN: c_int = 1;
pub const LUA_TNUMBER: c_int = 3;
pub const LUA_TSTRING: c_int = 4;
pub const LUA_TTABLE: c_int = 5;

// `lua_sethook` mask bits. LUA_MASKCOUNT = (1 << LUA_HOOKCOUNT) = (1 << 3).
pub const LUA_MASKCOUNT: c_int = 1 << 3;

// luaconf.h: LUAI_MAXSTACK = 1_000_000 on the LUA_INT_LONGLONG branch
// (default for 64-bit). LUA_REGISTRYINDEX = -LUAI_MAXSTACK - 1000.
pub const LUAI_MAXSTACK: c_int = 1_000_000;
pub const LUA_REGISTRYINDEX: c_int = -LUAI_MAXSTACK - 1000;

/// Replicates the C macro `lua_upvalueindex(i) = LUA_REGISTRYINDEX - i`.
/// Pseudo-index that a C closure can use to read its i-th upvalue.
#[inline]
pub const fn lua_upvalueindex(i: c_int) -> c_int {
    LUA_REGISTRYINDEX - i
}

/// Replicates lua's `lua_pushcfunction(L, f) = lua_pushcclosure(L, f, 0)`
/// macro. With `n = 0` the closure has no upvalues, so lua's source path
/// is `setfvalue(s2v(L->top), fn); api_incr_top(L);` -- a tagged-pointer
/// write with NO heap allocation. That allocation-free property is what
/// makes this the right primitive for setting up a `lua_pcall` from
/// outside a protected environment: the push itself cannot trip the
/// memory cap and call lua's panic handler.
#[inline]
pub unsafe fn lua_pushcfunction(L: *mut lua_State, f: lua_CFunction) {
    unsafe { lua_pushcclosure(L, f, 0) };
}

unsafe extern "C" {
    pub fn lua_newstate(alloc_fn: lua_Alloc, ud: *mut c_void) -> *mut lua_State;
    pub fn lua_close(L: *mut lua_State);

    pub fn lua_gettop(L: *mut lua_State) -> c_int;
    pub fn lua_absindex(L: *mut lua_State, idx: c_int) -> c_int;
    pub fn lua_checkstack(L: *mut lua_State, n: c_int) -> c_int;
    pub fn lua_copy(L: *mut lua_State, fromidx: c_int, toidx: c_int);
    pub fn lua_settop(L: *mut lua_State, idx: c_int);
    pub fn lua_type(L: *mut lua_State, idx: c_int) -> c_int;
    pub fn lua_tointegerx(L: *mut lua_State, idx: c_int, isnum: *mut c_int) -> lua_Integer;
    pub fn lua_tolstring(L: *mut lua_State, idx: c_int, len: *mut usize) -> *const c_char;
    pub fn lua_touserdata(L: *mut lua_State, idx: c_int) -> *mut c_void;
    pub fn lua_next(L: *mut lua_State, idx: c_int) -> c_int;

    pub fn lua_pcallk(
        L: *mut lua_State,
        nargs: c_int,
        nresults: c_int,
        msgh: c_int,
        ctx: lua_KContext,
        k: Option<lua_KFunction>,
    ) -> c_int;

    pub fn luaL_loadstring(L: *mut lua_State, s: *const c_char) -> c_int;

    pub fn lua_sethook(L: *mut lua_State, func: lua_Hook, mask: c_int, count: c_int);
    pub fn lua_pushnil(L: *mut lua_State);
    pub fn lua_pushboolean(L: *mut lua_State, b: c_int);
    pub fn lua_pushinteger(L: *mut lua_State, n: lua_Integer);
    pub fn lua_pushlstring(L: *mut lua_State, s: *const c_char, len: usize) -> *const c_char;
    pub fn lua_pushlightuserdata(L: *mut lua_State, p: *mut c_void);
    pub fn lua_pushcclosure(L: *mut lua_State, fn_: lua_CFunction, n: c_int);
    pub fn lua_setglobal(L: *mut lua_State, name: *const c_char);
    pub fn lua_createtable(L: *mut lua_State, narr: c_int, nrec: c_int);
    pub fn lua_setfield(L: *mut lua_State, idx: c_int, k: *const c_char);
    pub fn lua_getfield(L: *mut lua_State, idx: c_int, k: *const c_char) -> c_int;
    pub fn lua_getglobal(L: *mut lua_State, name: *const c_char) -> c_int;
    pub fn lua_rawget(L: *mut lua_State, idx: c_int) -> c_int;
    pub fn lua_pushvalue(L: *mut lua_State, idx: c_int);
    pub fn lua_callk(
        L: *mut lua_State,
        nargs: c_int,
        nresults: c_int,
        ctx: lua_KContext,
        k: Option<lua_KFunction>,
    );
    pub fn lua_rawseti(L: *mut lua_State, idx: c_int, n: lua_Integer);
    pub fn lua_rawgeti(L: *mut lua_State, idx: c_int, n: lua_Integer) -> c_int;
    pub fn lua_rawlen(L: *mut lua_State, idx: c_int) -> u64;
    pub fn lua_rawset(L: *mut lua_State, idx: c_int);
    pub fn lua_error(L: *mut lua_State) -> c_int;

    pub fn luaL_requiref(
        L: *mut lua_State,
        modname: *const c_char,
        openf: lua_CFunction,
        glb: c_int,
    );

    pub fn luaopen_base(L: *mut lua_State) -> c_int;
    pub fn luaopen_coroutine(L: *mut lua_State) -> c_int;
    pub fn luaopen_math(L: *mut lua_State) -> c_int;
    pub fn luaopen_string(L: *mut lua_State) -> c_int;
    pub fn luaopen_table(L: *mut lua_State) -> c_int;
    pub fn luaopen_utf8(L: *mut lua_State) -> c_int;
}

/// Rust replica of lua-5.4's `lua_getextraspace(L)` macro:
/// `((void *)((char *)(L) - LUA_EXTRASPACE))`. With our build (no
/// `LUA_EXTRASPACE` override in `luaconf.h`), the extraspace is
/// `sizeof(void *)` bytes immediately before the `lua_State *`.
/// This is lua's officially supported extension hook for stashing
/// per-state pointers retrievable from any callback that gets `L`.
#[inline]
pub unsafe fn lua_getextraspace(L: *mut lua_State) -> *mut c_void {
    unsafe {
        (L as *mut u8).sub(std::mem::size_of::<*mut c_void>()) as *mut c_void
    }
}

#[inline]
pub unsafe fn lua_pcall(
    L: *mut lua_State,
    nargs: c_int,
    nresults: c_int,
    msgh: c_int,
) -> c_int {
    unsafe { lua_pcallk(L, nargs, nresults, msgh, 0, None) }
}

#[inline]
pub unsafe fn lua_call(L: *mut lua_State, nargs: c_int, nresults: c_int) {
    unsafe { lua_callk(L, nargs, nresults, 0, None) };
}

#[inline]
pub unsafe fn lua_pop(L: *mut lua_State, n: c_int) {
    unsafe { lua_settop(L, -n - 1) };
}
