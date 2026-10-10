#![deny(unsafe_code)]

//! Hand-bound lua-5.4 sandbox for Ur Project autobuilder escape hatches.
//!
//! `pkg-lua` is the Lua sandbox behind recipe-supplied Lua:
//! `autobuilder-core` (classify-time `overrides.lua`), `pkg-build`
//! (`Phase::Lua`) and `version-line` (version snippets), covering the
//! edge cases a probe cannot express declaratively. The crate is a thin,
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
//! three modules. `sys` holds the hand-written `extern "C"`
//! declarations against the vendored lua-5.4 ABI. `sandbox` calls
//! into `sys` from a small, audited surface (the allocator, the
//! instruction hook, the trampoline and its protected-call thunks,
//! the `setmetatable` shim, and `Drop` for the state handle). `host_api` calls into `sys` from its marshalling
//! helpers, which read argument tables off the lua stack directly
//! rather than through the safe `LuaContext` accessors.
//!
//! Status: complete. Both caps are enforced, `open_safe_stdlib`,
//! `register` and `install_host_api` ship, and the sandbox-escape
//! suite covers the sealed-environment claims above -- see
//! `docs/components/pkg-lua.md`.

mod host_api;
mod sandbox;
mod sys;

pub use host_api::HostApi;
pub use sandbox::{Error, LuaContext, LuaSandbox, MAX_ERROR_MESSAGE};
