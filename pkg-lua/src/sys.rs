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
// FFI items are used from `#[cfg(test)] mod sys_smoke` in the crate root
// and (soon) from safe wrappers in higher-level modules; both consumers
// are crate-internal, so the lint defaults flag them as dead during the
// non-test lib build. Audit hygiene is preserved by keeping this module
// strictly to symbols some caller actually uses -- no speculative entries.
#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_longlong, c_void};

#[repr(C)]
pub struct lua_State {
    _private: [u8; 0],
}

pub type lua_Integer = c_longlong;
pub type lua_KContext = isize;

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

pub const LUA_OK: c_int = 0;
pub const LUA_MULTRET: c_int = -1;

unsafe extern "C" {
    pub fn lua_newstate(alloc_fn: lua_Alloc, ud: *mut c_void) -> *mut lua_State;
    pub fn lua_close(L: *mut lua_State);

    pub fn lua_gettop(L: *mut lua_State) -> c_int;
    pub fn lua_settop(L: *mut lua_State, idx: c_int);
    pub fn lua_tointegerx(L: *mut lua_State, idx: c_int, isnum: *mut c_int) -> lua_Integer;

    pub fn lua_pcallk(
        L: *mut lua_State,
        nargs: c_int,
        nresults: c_int,
        msgh: c_int,
        ctx: lua_KContext,
        k: Option<lua_KFunction>,
    ) -> c_int;

    pub fn luaL_loadstring(L: *mut lua_State, s: *const c_char) -> c_int;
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
pub unsafe fn lua_pop(L: *mut lua_State, n: c_int) {
    unsafe { lua_settop(L, -n - 1) };
}
