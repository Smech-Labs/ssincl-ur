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
//! Crate-level safety policy: unsafe is `deny`'d everywhere except
//! the `sys` module (planned), which holds the hand-written
//! `extern "C"` declarations against the vendored lua-5.4 ABI. All
//! callers of `sys` go through safe wrappers in this crate.
//!
//! Status: scaffold only. The full API (`LuaSandbox`, `HostApi`, the
//! sandbox-escape test suite) is forthcoming; see
//! `docs/components/pkg-lua.md` for the planned surface and acceptance
//! criteria.
