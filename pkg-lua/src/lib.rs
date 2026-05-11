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
//! the `sys` module, which holds the hand-written `extern "C"`
//! declarations against the vendored lua-5.4 ABI. All callers of
//! `sys` go through safe wrappers in this crate.
//!
//! Status: scaffold + vendored lua compile + hand-written FFI surface.
//! The safe `LuaSandbox` / `HostApi` API plus the sandbox-escape test
//! suite are forthcoming; see `docs/components/pkg-lua.md`.

mod sys;

#[cfg(test)]
#[allow(unsafe_code)]
mod sys_smoke {
    use crate::sys;
    use std::alloc::{alloc, dealloc, realloc, Layout};
    use std::ffi::{c_int, c_void};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Tracker {
        live_bytes: AtomicUsize,
        calls: AtomicUsize,
    }

    // Layout requires a non-zero size; align 16 is comfortably above
    // anything lua needs (lua_Integer / lua_Number are 8-byte on this
    // target) and stays consistent across alloc/realloc/dealloc.
    fn layout_for(size: usize) -> Layout {
        Layout::from_size_align(size.max(1), 16).unwrap()
    }

    unsafe extern "C" fn tracking_alloc(
        ud: *mut c_void,
        ptr: *mut c_void,
        osize: usize,
        nsize: usize,
    ) -> *mut c_void {
        let tracker = unsafe { &*(ud as *const Tracker) };
        tracker.calls.fetch_add(1, Ordering::Relaxed);

        if nsize == 0 {
            if !ptr.is_null() {
                unsafe { dealloc(ptr as *mut u8, layout_for(osize)) };
                tracker.live_bytes.fetch_sub(osize, Ordering::Relaxed);
            }
            return std::ptr::null_mut();
        }

        if ptr.is_null() {
            let new = unsafe { alloc(layout_for(nsize)) };
            if !new.is_null() {
                tracker.live_bytes.fetch_add(nsize, Ordering::Relaxed);
            }
            return new as *mut c_void;
        }

        let new = unsafe { realloc(ptr as *mut u8, layout_for(osize), nsize) };
        if !new.is_null() {
            tracker.live_bytes.fetch_sub(osize, Ordering::Relaxed);
            tracker.live_bytes.fetch_add(nsize, Ordering::Relaxed);
        }
        new as *mut c_void
    }

    #[test]
    fn newstate_loadstring_pcall_close_roundtrip() {
        let tracker_box = Box::new(Tracker {
            live_bytes: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        });
        let tracker_ptr = Box::into_raw(tracker_box);

        let l = unsafe { sys::lua_newstate(tracking_alloc, tracker_ptr as *mut c_void) };
        assert!(!l.is_null(), "lua_newstate returned NULL");

        let tracker = unsafe { &*tracker_ptr };
        assert!(tracker.calls.load(Ordering::Relaxed) > 0);
        assert!(tracker.live_bytes.load(Ordering::Relaxed) > 0);

        let src = b"return 1 + 41\0";
        let load_status = unsafe { sys::luaL_loadstring(l, src.as_ptr() as *const _) };
        assert_eq!(load_status, sys::LUA_OK, "luaL_loadstring failed");

        let call_status = unsafe { sys::lua_pcall(l, 0, sys::LUA_MULTRET, 0) };
        assert_eq!(call_status, sys::LUA_OK, "lua_pcall failed");

        assert_eq!(unsafe { sys::lua_gettop(l) }, 1);
        let mut isnum: c_int = 0;
        let result = unsafe { sys::lua_tointegerx(l, -1, &mut isnum) };
        assert_eq!(isnum, 1, "result is not a number");
        assert_eq!(result, 42);

        unsafe { sys::lua_pop(l, 1) };
        assert_eq!(unsafe { sys::lua_gettop(l) }, 0);

        unsafe { sys::lua_close(l) };

        assert_eq!(
            tracker.live_bytes.load(Ordering::Relaxed),
            0,
            "lua_close leaked memory",
        );

        unsafe { drop(Box::from_raw(tracker_ptr)) };
    }
}
