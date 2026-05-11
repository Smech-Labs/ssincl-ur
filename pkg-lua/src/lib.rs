#![deny(unsafe_code)]

//! Hand-bound lua-5.4 sandbox for urlinux autobuilder escape hatches.
//!
//! `pkg-lua` is the Lua sandbox used by `autobuilder-core` and the
//! `autobuilder-probe-*` family for edge-case build recipes that fall
//! outside what a probe can express declaratively. The crate is a thin,
//! auditable Rust wrapper over a vendored lua-5.4 C library; it does
//! not use `mlua`. The sandbox triad is: a memory cap enforced via
//! `lua_setallocf`, an instruction cap enforced via a debug hook, and
//! a sealed global environment (no `io`, `os`, `debug`, `package`,
//! `require`, `loadfile` -- only the host functions the caller
//! explicitly registers are reachable from Lua).
//!
//! The vendored lua-5.4.7 sources under `vendor/lua-5.4.7/` are
//! compiled into a static `liblua.a` by `build.rs`, with the
//! unsafe-stdlib translation units (`ldblib.c`, `liolib.c`,
//! `loadlib.c`, `loslib.c`, `linit.c`) deliberately excluded so that
//! their `luaopen_*` entry points are not even linkable.
//!
//! Crate-level safety policy: unsafe is `deny`'d everywhere except
//! the `sys` module (planned), which holds the hand-written
//! `extern "C"` declarations against the vendored lua-5.4 ABI. All
//! callers of `sys` go through safe wrappers in this crate.
//!
//! Status: scaffold + vendored lua compile. The full API
//! (`LuaSandbox`, `HostApi`, the sandbox-escape test suite) is
//! forthcoming; see `docs/components/pkg-lua.md` for the planned
//! surface and acceptance criteria.

#[cfg(test)]
#[allow(unsafe_code)]
mod link_smoke {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn lua_version(L: *mut c_void) -> f64;
    }

    #[test]
    fn liblua_links_and_reports_version_504() {
        let ver = unsafe { lua_version(std::ptr::null_mut()) };
        assert_eq!(ver, 504.0_f64, "expected lua core version 504.0, got {ver}");
    }
}
