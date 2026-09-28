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
                Ok(1)
            })?;
        }
        {
            let host = host.clone();
            self.register("detected_systems", move |ctx| {
                let systems = host.borrow().detected_systems();
                push_string_list(ctx, systems.iter().map(String::as_str));
                Ok(1)
            })?;
        }
        {
            let host = host.clone();
            self.register("emit_warning", move |ctx| {
                let msg = require_utf8_at(ctx, 1).map_err(|e| format!("emit_warning(msg): {e}"))?;
                host.borrow_mut().emit_warning(&msg);
                Ok(0)
            })?;
        }
        {
            let host = host.clone();
            self.register("emit_license", move |ctx| {
                let spdx = require_utf8_at(ctx, 1)
                    .map_err(|e| format!("emit_license(spdx, files): spdx: {e}"))?;
                let files = require_path_list(ctx, 2, "emit_license(spdx, files)")?;
                host.borrow_mut().emit_license(&spdx, &files);
                Ok(0)
            })?;
        }
        {
            let host = host.clone();
            self.register("emit_package", move |ctx| {
                let name = require_utf8_at(ctx, 1)
                    .map_err(|e| format!("emit_package(name, files, deps): name: {e}"))?;
                let files = require_path_list(ctx, 2, "emit_package(name, files, deps)")?;
                let deps = require_deps(ctx, 3)?;
                host.borrow_mut().emit_package(&name, &files, &deps);
                Ok(0)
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

/// Read a required sequence-of-strings argument as `Vec<PathBuf>`, in
/// index order. A table with any key outside `1..=#t` is refused: its
/// `lua_next` order would follow the hash layout, not the script.
fn require_path_list(
    ctx: &LuaContext<'_>,
    idx: i32,
    caller_hint: &str,
) -> Result<Vec<PathBuf>, String> {
    let state = ctx.state_ptr();
    let not_a_sequence = || format!("{caller_hint}: argument {idx} must be a sequence of strings");
    if unsafe { sys::lua_type(state, idx) } != sys::LUA_TTABLE {
        return Err(not_a_sequence());
    }

    let len = unsafe { sys::lua_rawlen(state, idx) };
    let mut keys = 0u64;
    unsafe {
        sys::lua_pushnil(state);
        while sys::lua_next(state, idx) != 0 {
            keys += 1;
            sys::lua_pop(state, 1);
        }
    }
    if keys != len {
        return Err(not_a_sequence());
    }

    let mut out = Vec::with_capacity(len as usize);
    for i in 1..=len {
        let s = unsafe {
            sys::lua_rawgeti(state, idx, i as i64);
            let s = require_utf8_at(ctx, -1);
            sys::lua_pop(state, 1);
            s
        };
        let s = s.map_err(|e| format!("{caller_hint}: argument {idx} element: {e}"))?;
        out.push(PathBuf::from(s));
    }
    Ok(out)
}

/// Read a `Deps` argument from a table with the shape
/// `{ requires = {...}, provides = {...}, conflicts = {...} }`. A
/// missing argument (`nil` / not provided) treats every section as
/// empty; a present non-table-shaped section is a runtime error.
fn require_deps(ctx: &mut LuaContext<'_>, idx: i32) -> Result<Deps, String> {
    let state = ctx.state_ptr();
    let ty = unsafe { sys::lua_type(state, idx) };
    if ty == sys::LUA_TNIL || ty == sys::LUA_TNONE {
        return Ok(Deps::default());
    }
    if ty != sys::LUA_TTABLE {
        return Err(format!(
            "emit_package: deps (argument {idx}) must be a table or nil"
        ));
    }

    // Lua-declared deps are operator escape-hatch edges; they land in the
    // `package` capability namespace (the soname/other namespaces come from
    // automatic generators, not hand-written Lua).
    let mut deps = Deps::default();
    if let Some(map) = read_map_field(ctx, idx, c"requires", string_value)? {
        deps.requires = in_package_namespace(map);
    }
    if let Some(map) = read_map_field(ctx, idx, c"conflicts", string_value)? {
        deps.conflicts = in_package_namespace(map);
    }
    // Provide values are ignored: `ProvideAttrs` carries nothing yet.
    if let Some(map) = read_map_field(ctx, idx, c"provides", |_, _, _| Ok(ProvideAttrs::default()))? {
        deps.provides = in_package_namespace(map);
    }
    Ok(deps)
}

fn in_package_namespace<V>(map: BTreeMap<String, V>) -> BTreeMap<Capability, V> {
    map.into_iter().map(|(k, v)| (Capability::package(k), v)).collect()
}

/// Read `table[field]` as a map with string keys, taking each value
/// from the top of the stack with `read_value(ctx, field, key)`.
/// Missing or nil yields `None`; any other non-table is an error.
fn read_map_field<V>(
    ctx: &mut LuaContext<'_>,
    table_idx: i32,
    field: &std::ffi::CStr,
    read_value: impl Fn(&LuaContext<'_>, &str, &str) -> Result<V, String>,
) -> Result<Option<BTreeMap<String, V>>, String> {
    let state = ctx.state_ptr();
    // Raw: an `__index` metamethod would run script code, and a lua
    // error from it would longjmp past this frame.
    let ty = ctx.raw_get_field(table_idx, field);
    let field = field.to_string_lossy();
    ctx.reserve(3);
    unsafe {
        if ty == sys::LUA_TNIL {
            sys::lua_pop(state, 1);
            return Ok(None);
        }
        if ty != sys::LUA_TTABLE {
            sys::lua_pop(state, 1);
            return Err(format!(
                "emit_package: deps.{field} must be a table (got lua type {ty})"
            ));
        }

        let mut out = BTreeMap::new();
        sys::lua_pushnil(state);
        while sys::lua_next(state, -2) != 0 {
            // key at -2, value at -1.
            let key = require_utf8_at(ctx, -2).map_err(|e| format!("deps.{field} key: {e}"))?;
            if key.is_empty() {
                return Err(format!("deps.{field}: capability name must not be empty"));
            }
            let val = read_value(ctx, &field, &key)?;
            out.insert(key, val);
            sys::lua_pop(state, 1); // pop value, keep key for next iteration
        }
        sys::lua_pop(state, 1); // pop the subtable
        Ok(Some(out))
    }
}

fn string_value(ctx: &LuaContext<'_>, field: &str, key: &str) -> Result<String, String> {
    require_utf8_at(ctx, -1).map_err(|e| format!("deps.{field} value for key {key:?}: {e}"))
}

/// Read the lua value at `idx` as a UTF-8 `String`. The lua type
/// is checked first so this never triggers `lua_tolstring`'s
/// in-place number-to-string coercion -- crucial when reading
/// table keys during a `lua_next` walk (where coercing the key
/// would corrupt the iterator) and useful in general for strict
/// type discipline at the marshalling boundary.
fn require_utf8_at(ctx: &LuaContext<'_>, idx: i32) -> Result<String, &'static str> {
    let state = ctx.state_ptr();
    unsafe {
        if sys::lua_type(state, idx) != sys::LUA_TSTRING {
            return Err("expected string");
        }
        let mut len: usize = 0;
        let p = sys::lua_tolstring(state, idx, &mut len);
        let bytes = std::slice::from_raw_parts(p as *const u8, len);
        std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| "not valid UTF-8")
    }
}
