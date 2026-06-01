//! The Rust->Lua host API exposed to autobuilder scripts.
//!
//! [`HostApi`] is the contract `autobuilder-core` (and probe authors)
//! implement; [`LuaSandbox::install_host_api`] wires all of its
//! methods as lua globals in the sandbox by registering one closure
//! per method (each one cloning the shared [`Rc<RefCell<H>>`] so the
//! callbacks can mutate the host through interior mutability while
//! the closure signature stays `Fn`).
//!
//! Marshalling:
//!
//! - `source_tree` returns a sequence of records: each element is a
//!   sub-table with `path` (string) and `type` (string, one of
//!   `"regular"` / `"symlink"` / `"directory"`), plus
//!   variant-specific keys (`size`/`sha256`/`mode` for regular files,
//!   `target` for symlinks, `mode` for directories). Scripts walk
//!   the outer table with `#tree` and `tree[i]`.
//! - `detected_systems` returns a sequence of strings.
//! - `emit_warning(msg)` takes a single string.
//! - `emit_license(spdx, files)` takes a string and a sequence of
//!   strings. Each path in `files` is forwarded as a [`PathBuf`]
//!   (lua side passes plain strings).
//! - `emit_package(name, files, deps)` takes the same shape as
//!   `emit_license` plus a `deps` table: `{ requires = {name=ver},
//!   provides = {name=anything}, conflicts = {name=ver} }`. Keys
//!   missing from the lua table map to empty maps on the Rust side.
//!
//! All lua strings cross the boundary as bytes; non-UTF-8 is rejected
//! at the marshalling boundary so the Rust side sees `&str` /
//! `PathBuf` safely.
//!
//! Crate root denies `unsafe_code`; this module locally re-allows it
//! for the FFI-edge marshalling helpers below.
#![allow(unsafe_code)]

use crate::sandbox::{Error, LuaContext, LuaSandbox};
use crate::sys;
use pkg_format::{Capability, Deps, FileEntry, ProvideAttrs};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::c_int;
use std::path::PathBuf;
use std::rc::Rc;

pub trait HostApi {
    fn source_tree(&self) -> Vec<FileEntry>;
    fn detected_systems(&self) -> Vec<String>;
    fn emit_package(&mut self, name: &str, files: &[PathBuf], deps: &Deps);
    fn emit_warning(&mut self, msg: &str);
    fn emit_license(&mut self, spdx: &str, files: &[PathBuf]);
}

impl LuaSandbox {
    /// Register every method of `host` as a lua global with the
    /// matching name. The closures clone `host` so each registered
    /// callback shares the same `RefCell` and mutations from lua
    /// side are observable through any other `Rc` clone the caller
    /// kept.
    ///
    /// The caller is responsible for the wrapping (`Rc<RefCell<H>>`)
    /// so they can read back the accumulated emit_* results after
    /// `run()` returns.
    pub fn install_host_api<H>(&mut self, host: Rc<RefCell<H>>) -> Result<(), Error>
    where
        H: HostApi + 'static,
    {
        {
            let host = host.clone();
            self.register("source_tree", move |ctx| {
                let entries = host.borrow().source_tree();
                push_file_entry_list(ctx, &entries);
                1
            })?;
        }
        {
            let host = host.clone();
            self.register("detected_systems", move |ctx| {
                let systems = host.borrow().detected_systems();
                push_string_list(ctx, systems.iter().map(String::as_str));
                1
            })?;
        }
        {
            let host = host.clone();
            self.register("emit_warning", move |ctx| {
                let msg = require_utf8_at(ctx, 1, "emit_warning(msg)");
                host.borrow_mut().emit_warning(&msg);
                0
            })?;
        }
        {
            let host = host.clone();
            self.register("emit_license", move |ctx| {
                let spdx = require_utf8_at(ctx, 1, "emit_license(spdx, files): spdx");
                let files = require_path_list(ctx, 2, "emit_license(spdx, files)");
                host.borrow_mut().emit_license(&spdx, &files);
                0
            })?;
        }
        {
            let host = host.clone();
            self.register("emit_package", move |ctx| {
                let name = require_utf8_at(ctx, 1, "emit_package(name, files, deps): name");
                let files = require_path_list(ctx, 2, "emit_package(name, files, deps)");
                let deps = require_deps(ctx, 3);
                host.borrow_mut().emit_package(&name, &files, &deps);
                0
            })?;
        }
        Ok(())
    }
}

fn push_file_entry_list(ctx: &mut LuaContext<'_>, entries: &[FileEntry]) {
    ctx.push_new_table(entries.len() as i32, 0);
    for (i, entry) in entries.iter().enumerate() {
        push_file_entry(ctx, entry);
        ctx.raw_seti(-2, (i + 1) as i64);
    }
}

fn push_file_entry(ctx: &mut LuaContext<'_>, entry: &FileEntry) {
    ctx.push_new_table(0, 5);
    push_string_field(ctx, c"path", entry.path());
    match entry {
        FileEntry::Regular(r) => {
            push_string_field(ctx, c"type", "regular");
            push_integer_field(ctx, c"mode", r.mode as i64);
            push_string_field(ctx, c"sha256", &r.sha256);
            push_integer_field(ctx, c"size", r.size as i64);
        }
        FileEntry::Symlink(s) => {
            push_string_field(ctx, c"type", "symlink");
            push_string_field(ctx, c"target", &s.target);
        }
        FileEntry::Directory(d) => {
            push_string_field(ctx, c"type", "directory");
            push_integer_field(ctx, c"mode", d.mode as i64);
        }
    }
}

fn push_string_list<'a, I>(ctx: &mut LuaContext<'_>, items: I)
where
    I: ExactSizeIterator<Item = &'a str>,
{
    ctx.push_new_table(items.len() as i32, 0);
    for (i, s) in items.enumerate() {
        ctx.push_string(s.as_bytes());
        ctx.raw_seti(-2, (i + 1) as i64);
    }
}

fn push_string_field(ctx: &mut LuaContext<'_>, key: &std::ffi::CStr, value: &str) {
    ctx.push_string(value.as_bytes());
    ctx.set_field(-2, key);
}

fn push_integer_field(ctx: &mut LuaContext<'_>, key: &std::ffi::CStr, value: i64) {
    ctx.push_integer(value);
    ctx.set_field(-2, key);
}

/// Read a required sequence-of-strings argument as `Vec<PathBuf>`.
/// Iterates the array part by 1-indexed `lua_rawgeti`-equivalent
/// (via `lua_next` over the table -- ordering matches the array part
/// for sequence-shaped tables).
fn require_path_list(ctx: &LuaContext<'_>, idx: i32, caller_hint: &str) -> Vec<PathBuf> {
    if !is_table_at(ctx, idx) {
        lua_error_with(
            ctx,
            &format!("{caller_hint}: argument {idx} must be a table of strings"),
        );
    }

    let mut out = Vec::new();
    let state = ctx.state_ptr();
    unsafe {
        // Push nil as the first key; lua_next then pops the key and
        // pushes the next (key, value) pair, or pushes nothing and
        // returns 0 once the table is exhausted.
        sys::lua_pushnil(state);
        while sys::lua_next(state, idx) != 0 {
            // value at -1, key at -2.
            let s = require_utf8_at(
                ctx,
                -1,
                &format!("{caller_hint}: argument {idx} element"),
            );
            out.push(PathBuf::from(s));
            // Pop value, keep key for next iteration.
            pop_n(state, 1);
        }
    }
    out
}

/// Read a `Deps` argument from a table with the shape
/// `{ requires = {...}, provides = {...}, conflicts = {...} }`. A
/// missing argument (`nil` / not provided) treats every section as
/// empty; a present non-table-shaped section is a runtime error.
fn require_deps(ctx: &LuaContext<'_>, idx: i32) -> Deps {
    let state = ctx.state_ptr();
    let ty = unsafe { sys::lua_type(state, idx) };
    if ty == sys::LUA_TNIL || ty == sys::LUA_TNONE {
        return Deps::default();
    }
    if ty != sys::LUA_TTABLE {
        lua_error_with(
            ctx,
            &format!("emit_package: deps (argument {idx}) must be a table or nil"),
        );
    }

    // Lua-declared deps are operator escape-hatch edges; they land in the
    // `package` capability namespace (the soname/other namespaces come from
    // automatic generators, not hand-written Lua).
    let mut deps = Deps::default();
    if let Some(map) = read_string_map_field(ctx, idx, c"requires") {
        deps.requires = map.into_iter().map(|(k, v)| (Capability::package(k), v)).collect();
    }
    if let Some(map) = read_string_map_field(ctx, idx, c"conflicts") {
        deps.conflicts = map.into_iter().map(|(k, v)| (Capability::package(k), v)).collect();
    }
    if let Some(map) = read_provide_map_field(ctx, idx, c"provides") {
        deps.provides = map.into_iter().map(|(k, v)| (Capability::package(k), v)).collect();
    }
    deps
}

/// Read `table[field]` if present and a table, returning a
/// `BTreeMap<String, String>` (string keys, string values). Missing
/// or nil yields `None`; wrong shape raises a lua error.
fn read_string_map_field(
    ctx: &LuaContext<'_>,
    table_idx: i32,
    field: &std::ffi::CStr,
) -> Option<BTreeMap<String, String>> {
    let state = ctx.state_ptr();
    unsafe {
        // `lua_getfield` reads from `table_idx` and pushes the result
        // onto the top of the stack; from there the iteration math
        // (`-2` for the subtable, `pop_n(1)` to drop it) is relative
        // to the new top, so `table_idx`'s absolute-vs-relative form
        // is immaterial.
        let ty = sys::lua_getfield(state, table_idx, field.as_ptr());
        if ty == sys::LUA_TNIL {
            pop_n(state, 1);
            return None;
        }
        if ty != sys::LUA_TTABLE {
            pop_n(state, 1);
            lua_error_with(
                ctx,
                &format!(
                    "emit_package: deps.{} must be a table (got lua type {})",
                    field.to_string_lossy(),
                    ty
                ),
            );
        }

        let mut out = BTreeMap::new();
        sys::lua_pushnil(state);
        while sys::lua_next(state, -2) != 0 {
            // key at -2, value at -1.
            let key = require_utf8_at(ctx, -2, &format!("deps.{} key", field.to_string_lossy()));
            let val = require_utf8_at(
                ctx,
                -1,
                &format!("deps.{} value for key {:?}", field.to_string_lossy(), key),
            );
            out.insert(key, val);
            pop_n(state, 1); // pop value, keep key for next iteration
        }
        pop_n(state, 1); // pop the subtable
        Some(out)
    }
}

/// Read `deps.provides` -- a table whose keys are provide names and
/// whose values can be anything (currently `ProvideAttrs` is empty;
/// we ignore the values).
fn read_provide_map_field(
    ctx: &LuaContext<'_>,
    table_idx: i32,
    field: &std::ffi::CStr,
) -> Option<BTreeMap<String, ProvideAttrs>> {
    let state = ctx.state_ptr();
    unsafe {
        // See `read_string_map_field` for why `table_idx` is passed
        // directly: `lua_getfield` is index-agnostic and the
        // subsequent iteration is purely top-relative.
        let ty = sys::lua_getfield(state, table_idx, field.as_ptr());
        if ty == sys::LUA_TNIL {
            pop_n(state, 1);
            return None;
        }
        if ty != sys::LUA_TTABLE {
            pop_n(state, 1);
            lua_error_with(
                ctx,
                &format!(
                    "emit_package: deps.{} must be a table (got lua type {})",
                    field.to_string_lossy(),
                    ty
                ),
            );
        }

        let mut out = BTreeMap::new();
        sys::lua_pushnil(state);
        while sys::lua_next(state, -2) != 0 {
            let key = require_utf8_at(ctx, -2, &format!("deps.{} key", field.to_string_lossy()));
            out.insert(key, ProvideAttrs::default());
            pop_n(state, 1);
        }
        pop_n(state, 1);
        Some(out)
    }
}

/// Read the lua value at `idx` as a UTF-8 `String`. The lua type
/// is checked first so this never triggers `lua_tolstring`'s
/// in-place number-to-string coercion -- crucial when reading
/// table keys during a `lua_next` walk (where coercing the key
/// would corrupt the iterator) and useful in general for strict
/// type discipline at the marshalling boundary.
fn require_utf8_at(ctx: &LuaContext<'_>, idx: i32, caller_hint: &str) -> String {
    let state = ctx.state_ptr();
    unsafe {
        if sys::lua_type(state, idx) != sys::LUA_TSTRING {
            lua_error_with(ctx, &format!("{caller_hint}: expected string"));
        }
        let mut len: usize = 0;
        let p = sys::lua_tolstring(state, idx, &mut len);
        // Defensive: type-checked above, so p cannot be null here.
        let bytes = std::slice::from_raw_parts(p as *const u8, len);
        match std::str::from_utf8(bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => lua_error_with(ctx, &format!("{caller_hint}: not valid UTF-8")),
        }
    }
}

fn is_table_at(ctx: &LuaContext<'_>, idx: i32) -> bool {
    unsafe { sys::lua_type(ctx.state_ptr(), idx) == sys::LUA_TTABLE }
}

/// Pop `n` slots off the top of the stack via `lua_settop`.
unsafe fn pop_n(l: *mut sys::lua_State, n: c_int) {
    unsafe { sys::lua_settop(l, sys::lua_gettop(l) - n) };
}

/// Push `msg` as a lua string and call `lua_error` (which longjmps
/// out of the current call frame -- this function never returns).
/// Marked `-> !` so Rust knows control doesn't fall through.
fn lua_error_with(ctx: &LuaContext<'_>, msg: &str) -> ! {
    let state = ctx.state_ptr();
    let bytes = msg.as_bytes();
    unsafe {
        sys::lua_pushlstring(state, bytes.as_ptr() as *const _, bytes.len());
        sys::lua_error(state);
    }
    // lua_error never returns, but the compiler can't see through FFI;
    // unreachable_unchecked would risk UB if lua_error ever did return,
    // so use the safe variant.
    unreachable!("lua_error returned")
}
