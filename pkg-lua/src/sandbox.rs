//! Safe wrapper around a single lua-5.4 sandbox.
//!
//! [`LuaSandbox::create`] returns a freshly-built lua state with two
//! resource caps and an empty global environment. No standard library
//! is opened; lua scripts see an empty `_G` and can rely only on the
//! lua language itself (numbers, strings, tables, control flow) plus
//! whatever host functions the caller wires in through
//! [`LuaSandbox::register`] or [`LuaSandbox::install_host_api`].
//!
//! Caps are enforced empirically at runtime:
//!
//! - **Memory cap** -- a `lua_setallocf`-compatible allocator counts
//!   live bytes and returns `NULL` whenever the next allocation would
//!   push the running total past the cap. lua surfaces NULL as
//!   `LUA_ERRMEM` through its internal mechanism, which `run` maps to
//!   [`Error::MemoryDuringRun`]. The cap is sandbox-wide: long-lived
//!   globals from one `run` count against the cap for the next.
//! - **Instruction cap** -- a debug hook installed via `lua_sethook`
//!   with `LUA_MASKCOUNT` fires every `HOOK_INSTRUCTIONS_PER_FIRE`
//!   VM instructions. The hook accumulates the count; once it
//!   exceeds the per-run cap it flips an abort flag and calls
//!   `lua_error` to longjmp out. The cap resets to zero at the
//!   start of every `run` call.
//!
//! Both caps share a single heap-allocated `SandboxState` that lua
//! sees two ways: as the `ud` parameter handed to the allocator at
//! `lua_newstate`, and as a pointer written into `lua_getextraspace`
//! so the hook can recover it from `L` alone.
//!
//! Crate root denies `unsafe_code`; this module locally re-allows it
//! so the safe-wrapper surface and the two `extern "C"` callbacks
//! (`capping_alloc`, `instruction_hook`) can call into `sys`.
#![allow(unsafe_code)]

use crate::sys;
use std::cell::Cell;
use std::ffi::{c_int, c_void, CString};
use std::marker::PhantomData;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::NonNull;

pub struct LuaSandbox {
    state: NonNull<sys::lua_State>,
    sandbox_state: NonNull<SandboxState>,
    registered: Vec<*mut Registered>,
}

/// A registered host function. `Ok(n)` leaves `n` values on the lua
/// stack; `Err(msg)` is a validation failure that only
/// [`trampoline`] turns into a lua error.
type HostFn = Box<dyn Fn(&mut LuaContext<'_>) -> Result<i32, String> + 'static>;

struct Registered {
    closure: HostFn,
}

/// Per-call view of a host function's stack frame.
///
/// Handed to closures registered via [`LuaSandbox::register`]. The
/// reading methods (`arg_count`, `arg_integer`, `arg_string`) borrow
/// `&self`; the pushing methods (`push_*`) borrow `&mut self`, so the
/// borrow checker prevents reading an argument that a subsequent
/// `push` could invalidate.
pub struct LuaContext<'a> {
    state: *mut sys::lua_State,
    _phantom: PhantomData<&'a mut sys::lua_State>,
}

impl<'a> LuaContext<'a> {
    /// Number of arguments the script passed in this call.
    pub fn arg_count(&self) -> i32 {
        unsafe { sys::lua_gettop(self.state) }
    }

    /// Read the `idx`-th argument (1-indexed, lua convention) as a
    /// signed 64-bit integer. Returns `None` if the slot is absent,
    /// nil, or not coercible to an integer.
    pub fn arg_integer(&self, idx: i32) -> Option<i64> {
        let mut isnum: c_int = 0;
        let v = unsafe { sys::lua_tointegerx(self.state, idx, &mut isnum) };
        if isnum != 0 { Some(v) } else { None }
    }

    /// Read the `idx`-th argument as a byte slice (lua strings are
    /// 8-bit-clean and may contain non-UTF-8 bytes). The returned
    /// slice borrows from lua's stack; the borrow checker keeps it
    /// alive only until the next `push_*` call on this context.
    /// Returns `None` if the slot is absent or not a string-coercible
    /// value.
    pub fn arg_string(&self, idx: i32) -> Option<&[u8]> {
        let mut len: usize = 0;
        let p = unsafe { sys::lua_tolstring(self.state, idx, &mut len) };
        if p.is_null() {
            None
        } else {
            Some(unsafe { std::slice::from_raw_parts(p as *const u8, len) })
        }
    }

    /// Push an integer return value.
    pub fn push_integer(&mut self, n: i64) {
        unsafe { sys::lua_pushinteger(self.state, n) };
    }

    /// Push a byte-string return value.
    pub fn push_string(&mut self, s: &[u8]) {
        unsafe {
            sys::lua_pushlstring(self.state, s.as_ptr() as *const _, s.len());
        }
    }

    /// Push a nil return value.
    pub fn push_nil(&mut self) {
        unsafe { sys::lua_pushnil(self.state) };
    }

    /// Push a boolean return value.
    pub fn push_boolean(&mut self, b: bool) {
        unsafe { sys::lua_pushboolean(self.state, b as c_int) };
    }

    /// Push a new empty table onto the stack. `array_hint` and
    /// `record_hint` are advisory; lua uses them to pre-allocate the
    /// array and hash parts. Pass `0` for either if unsure.
    pub fn push_new_table(&mut self, array_hint: i32, record_hint: i32) {
        unsafe { sys::lua_createtable(self.state, array_hint, record_hint) };
    }

    /// Pop the top of the stack and assign it to `table[name]`. The
    /// table at `table_idx` stays on the stack.
    pub fn set_field(&mut self, table_idx: i32, name: &std::ffi::CStr) {
        unsafe { sys::lua_setfield(self.state, table_idx, name.as_ptr()) };
    }

    /// Pop the top of the stack and assign it to `table[n]` (without
    /// running any metamethod). The table at `table_idx` stays on the
    /// stack. `n` is 1-indexed per lua convention.
    pub fn raw_seti(&mut self, table_idx: i32, n: i64) {
        unsafe { sys::lua_rawseti(self.state, table_idx, n) };
    }

    /// Raw lua state pointer for crate-internal marshalling helpers.
    /// Not part of the public API surface: external callers should
    /// route through the typed `arg_*` / `push_*` methods.
    pub(crate) fn state_ptr(&self) -> *mut sys::lua_State {
        self.state
    }
}

struct SandboxState {
    live_bytes: Cell<usize>,
    memory_cap: usize,
    instructions: Cell<u64>,
    instruction_cap: u64,
    instruction_limit_exceeded: Cell<bool>,
}

// Granularity of instruction-cap accounting. Smaller = tighter cap
// adherence + more hook-call overhead; 1000 keeps overhead invisible
// for normal scripts while keeping cap slippage under 0.1% on caps
// upwards of 1e6 instructions.
const HOOK_INSTRUCTIONS_PER_FIRE: c_int = 1000;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("memory cap reached during sandbox setup")]
    Memory,
    #[error("memory cap reached during execution")]
    MemoryDuringRun,
    #[error("instruction cap reached")]
    InstructionLimit,
    #[error("lua syntax error")]
    Syntax,
    #[error("lua runtime error")]
    Runtime,
    #[error("source contained an embedded NUL byte")]
    SourceContainsNul,
    #[error("internal lua error (status {0})")]
    Internal(c_int),
}

impl LuaSandbox {
    /// Build a fresh sandbox with the two caps and an EMPTY global
    /// environment: zero `luaopen_*` calls, `_G` not even set.
    /// Scripts see the lua language itself (numbers, strings, tables,
    /// control flow) and nothing else; even `assert` and `error` are
    /// nil. Use [`open_safe_stdlib`](Self::open_safe_stdlib) to opt
    /// in to the safe-by-default stdlib subset, and
    /// [`register`](Self::register) /
    /// [`install_host_api`](Self::install_host_api) to expose host
    /// functions.
    pub fn create(memory_cap: usize, instruction_cap: u64) -> Result<Self, Error> {
        let state_ptr = Box::into_raw(Box::new(SandboxState {
            live_bytes: Cell::new(0),
            memory_cap,
            instructions: Cell::new(0),
            instruction_cap,
            instruction_limit_exceeded: Cell::new(false),
        }));

        let l = unsafe { sys::lua_newstate(capping_alloc, state_ptr as *mut c_void) };
        let Some(state) = NonNull::new(l) else {
            drop(unsafe { Box::from_raw(state_ptr) });
            return Err(Error::Memory);
        };

        unsafe {
            let extraspace = sys::lua_getextraspace(state.as_ptr());
            std::ptr::write(extraspace as *mut *mut SandboxState, state_ptr);
            sys::lua_sethook(
                state.as_ptr(),
                instruction_hook,
                sys::LUA_MASKCOUNT,
                HOOK_INSTRUCTIONS_PER_FIRE,
            );
        }

        Ok(Self {
            state,
            sandbox_state: unsafe { NonNull::new_unchecked(state_ptr) },
            registered: Vec::new(),
        })
    }

    /// Open the safe-by-default subset of lua's standard library so
    /// scripts can use `assert`, `error`, `string.format`,
    /// `table.concat`, `math.max`, and similar pure-CPU primitives
    /// without every consumer registering their own Rust shims.
    ///
    /// Opt-in: a fresh `LuaSandbox::create` still starts with an
    /// empty global environment; callers wanting the language-only
    /// view pass on this method. The existing escape suite verifies
    /// that strict-default behavior unchanged.
    ///
    /// Libraries opened (the same curated set `build.rs` compiles
    /// into `liblua.a`): `lbaselib`, `lcorolib`, `lmathlib`,
    /// `lstrlib`, `ltablib`, `lutf8lib`.
    ///
    /// After opening the libs, seven names are nil'd back out:
    ///
    /// - `load`, `loadfile`, `dofile` -- arbitrary code / file
    ///   loading is the highest-impact escape route; bytecode
    ///   injection in particular would let one script run any
    ///   other script.
    /// - `pcall`, `xpcall` -- they catch the `lua_error` the
    ///   instruction-cap hook uses to abort. Exposing them would
    ///   let a script DoS the sandbox by catching the abort in a
    ///   hot loop (`while true do pcall(function() while true do
    ///   end end) end`). The cap fires per pcall iteration, the
    ///   pcall swallows it, the script never exits.
    ///   `coroutine.resume` catches errors the same way and is nil'd
    ///   for the same reason; `coroutine.wrap` re-raises and stays.
    /// - `print` -- bypasses `emit_warning` as the canonical
    ///   host-mediated output channel.
    ///
    /// `setmetatable` refuses a metatable with a `__gc` field: lua
    /// runs finalizers with hooks off, so a looping `__gc` would hang
    /// `run` or `Drop` past the instruction cap.
    ///
    /// The instruction cap counts VM instructions, not time: a single
    /// C library call (`string.rep`, `table.concat`, a pattern match)
    /// runs as one step. The vendored `lstrlib.c` bounds pattern
    /// backtracking by a step count, but callers that need a hard
    /// wall-clock bound must still keep an external timeout.
    ///
    /// Order: open the stdlib before the first `run` if you want it
    /// visible to that run. Mixing with `install_host_api` is fine in
    /// either order; the host-API names don't collide with stdlib
    /// names.
    pub fn open_safe_stdlib(&mut self) -> Result<(), Error> {
        // luaL_requiref allocates heavily (opening each lib builds
        // its function table); lua_setglobal can also allocate when
        // the globals table grows. Wrap the whole sequence in
        // `lua_pcall` so a memory-cap failure does not fall through
        // to lua's default panic handler (which calls `abort()`).
        let l = self.state.as_ptr();
        let status = unsafe {
            sys::lua_pushcfunction(l, open_safe_stdlib_bootstrap);
            sys::lua_pcall(l, 0, 0, 0)
        };
        if status != sys::LUA_OK {
            unsafe { sys::lua_pop(l, 1) };
            return Err(translate_setup_status(status));
        }
        Ok(())
    }

    /// Bind `f` to the global name `name` in this sandbox. The closure
    /// receives a [`LuaContext`] for argument access and return-value
    /// pushing; its return value is the number of values pushed onto
    /// the lua stack.
    ///
    /// Panics in `f` are caught at the FFI boundary and surfaced as a
    /// lua runtime error -- never as undefined behavior across the
    /// `extern "C"` frame.
    ///
    /// The closure is `'static` and `Fn` (not `FnMut`); host state
    /// that needs mutation should be threaded through interior-
    /// mutability primitives (`Rc<RefCell<_>>`, `Arc<Mutex<_>>`) the
    /// closure clones.
    ///
    /// Re-registering an existing name overwrites the global; the
    /// old closure's storage stays alive until the sandbox is
    /// dropped.
    pub fn register<F>(&mut self, name: &str, f: F) -> Result<(), Error>
    where
        F: Fn(&mut LuaContext<'_>) -> Result<i32, String> + 'static,
    {
        let cname = CString::new(name).map_err(|_| Error::SourceContainsNul)?;
        let registered = Box::into_raw(Box::new(Registered {
            closure: Box::new(f),
        }));

        // Wire the closure into a global behind `lua_pcall`: a
        // memory-cap failure during `lua_pushcclosure(n=1)` or
        // `lua_setglobal` (both allocate) would otherwise fire lua's
        // default panic handler -- which calls `abort()` -- because
        // these calls happen outside any protected environment.
        //
        // The bootstrap reads its two inputs (Registered pointer and
        // cname) as lightuserdata args; the three pushes that set up
        // the pcall are themselves allocation-free
        // (`lua_pushcfunction` with `n=0` and `lua_pushlightuserdata`),
        // so the protection cannot recurse into the same hazard.
        let l = self.state.as_ptr();
        let status = unsafe {
            sys::lua_pushcfunction(l, register_bootstrap);
            sys::lua_pushlightuserdata(l, registered as *mut c_void);
            sys::lua_pushlightuserdata(l, cname.as_ptr() as *mut c_void);
            sys::lua_pcall(l, 2, 0, 0)
        };

        if status != sys::LUA_OK {
            unsafe {
                sys::lua_pop(l, 1); // error object
                drop(Box::from_raw(registered));
            }
            return Err(translate_setup_status(status));
        }

        self.registered.push(registered);
        Ok(())
    }

    pub fn run(&mut self, source: &str) -> Result<(), Error> {
        let cstr = CString::new(source).map_err(|_| Error::SourceContainsNul)?;
        let l = self.state.as_ptr();
        let state = unsafe { self.sandbox_state.as_ref() };
        state.instructions.set(0);
        state.instruction_limit_exceeded.set(false);

        let load_status = unsafe { sys::luaL_loadstring(l, cstr.as_ptr()) };
        if load_status != sys::LUA_OK {
            unsafe { sys::lua_pop(l, 1) };
            return Err(match load_status {
                sys::LUA_ERRSYNTAX => Error::Syntax,
                sys::LUA_ERRMEM => Error::MemoryDuringRun,
                other => Error::Internal(other),
            });
        }

        let call_status = unsafe { sys::lua_pcall(l, 0, sys::LUA_MULTRET, 0) };
        if call_status == sys::LUA_OK && state.instruction_limit_exceeded.get() {
            unsafe { sys::lua_settop(l, 0) };
            return Err(Error::InstructionLimit);
        }
        if call_status != sys::LUA_OK {
            unsafe { sys::lua_pop(l, 1) };
            if state.instruction_limit_exceeded.get() {
                return Err(Error::InstructionLimit);
            }
            return Err(match call_status {
                sys::LUA_ERRRUN => Error::Runtime,
                sys::LUA_ERRMEM => Error::MemoryDuringRun,
                other => Error::Internal(other),
            });
        }

        unsafe { sys::lua_settop(l, 0) };
        Ok(())
    }
}

impl Drop for LuaSandbox {
    fn drop(&mut self) {
        unsafe {
            // lua_close routes its teardown allocations through
            // capping_alloc, which reads SandboxState; the state must
            // stay alive until lua is gone.
            sys::lua_close(self.state.as_ptr());
            drop(Box::from_raw(self.sandbox_state.as_ptr()));
            // After lua_close, every lightuserdata referencing one of
            // our Registered pointers is unreachable from C; reclaim
            // each Box. Re-registered names accumulate stale entries
            // here; they all drop on sandbox teardown.
            for raw in self.registered.drain(..) {
                drop(Box::from_raw(raw));
            }
        }
    }
}

/// Translate a `lua_pcall` status from a setup call into a typed
/// [`Error`]. The error object on lua's stack is the caller's
/// responsibility to pop before calling this.
fn translate_setup_status(status: c_int) -> Error {
    match status {
        sys::LUA_ERRMEM => Error::Memory,
        sys::LUA_ERRRUN => Error::Runtime,
        other => Error::Internal(other),
    }
}

/// Bootstrap for [`LuaSandbox::register`], called via `lua_pcall` from
/// the outer Rust shim. Reads two lightuserdata arguments:
/// arg 1 is a `*mut Registered`, arg 2 is a `*const c_char` cname
/// pointer (cast to `*mut c_void` only because lua's lightuserdata
/// signature is `*mut`; the pointee is still read-only). Performs the
/// two allocating operations (`lua_pushcclosure(n=1)` and
/// `lua_setglobal`) that need protection.
unsafe extern "C" fn register_bootstrap(l: *mut sys::lua_State) -> c_int {
    unsafe {
        let registered = sys::lua_touserdata(l, 1) as *mut Registered;
        let cname = sys::lua_touserdata(l, 2) as *const std::ffi::c_char;
        sys::lua_pushlightuserdata(l, registered as *mut c_void);
        sys::lua_pushcclosure(l, trampoline, 1);
        sys::lua_setglobal(l, cname);
    }
    0
}

/// Bootstrap for [`LuaSandbox::open_safe_stdlib`], called via
/// `lua_pcall` from the outer Rust shim. Opens the six safe libs via
/// `luaL_requiref`, wraps `setmetatable` (idempotently), then nils out
/// the denylist (`load`, `loadfile`, `dofile`, `pcall`, `xpcall`,
/// `print`, `coroutine.resume`). Allocation failures along the way
/// surface to the surrounding pcall as `LUA_ERRMEM` rather than firing
/// lua's default panic handler.
unsafe extern "C" fn open_safe_stdlib_bootstrap(l: *mut sys::lua_State) -> c_int {
    unsafe {
        for &(modname, openf) in &[
            (c"_G".as_ptr(), sys::luaopen_base as sys::lua_CFunction),
            (c"coroutine".as_ptr(), sys::luaopen_coroutine as sys::lua_CFunction),
            (c"math".as_ptr(), sys::luaopen_math as sys::lua_CFunction),
            (c"string".as_ptr(), sys::luaopen_string as sys::lua_CFunction),
            (c"table".as_ptr(), sys::luaopen_table as sys::lua_CFunction),
            (c"utf8".as_ptr(), sys::luaopen_utf8 as sys::lua_CFunction),
        ] {
            sys::luaL_requiref(l, modname, openf, 1);
            sys::lua_pop(l, 1);
        }

        let base_setmetatable = c"pkg-lua.base_setmetatable".as_ptr();
        if sys::lua_getfield(l, sys::LUA_REGISTRYINDEX, base_setmetatable) == sys::LUA_TNIL {
            sys::lua_getglobal(l, c"setmetatable".as_ptr());
            sys::lua_pushvalue(l, -1);
            sys::lua_setfield(l, sys::LUA_REGISTRYINDEX, base_setmetatable);
            sys::lua_pushcclosure(l, setmetatable_without_gc, 1);
            sys::lua_setglobal(l, c"setmetatable".as_ptr());
        }
        sys::lua_pop(l, 1);

        for &name in &[
            c"load".as_ptr(),
            c"loadfile".as_ptr(),
            c"dofile".as_ptr(),
            c"pcall".as_ptr(),
            c"xpcall".as_ptr(),
            c"print".as_ptr(),
        ] {
            sys::lua_pushnil(l);
            sys::lua_setglobal(l, name);
        }

        sys::lua_getglobal(l, c"coroutine".as_ptr());
        sys::lua_pushnil(l);
        sys::lua_setfield(l, -2, c"resume".as_ptr());
        sys::lua_pop(l, 1);
    }
    0
}

/// `setmetatable` as the safe stdlib exposes it: the base function
/// (upvalue 1) behind a refusal of any metatable carrying `__gc`. lua
/// runs finalizers with hooks disabled (lgc.c GCTM), so a `__gc` loop
/// escapes the instruction cap in `run` and again in `lua_close`. lua
/// marks an object for finalization only at `setmetatable` time and
/// scripts cannot create userdata, so this is the only way in.
unsafe extern "C" fn setmetatable_without_gc(l: *mut sys::lua_State) -> c_int {
    unsafe {
        if sys::lua_type(l, 2) == sys::LUA_TTABLE {
            sys::lua_pushlstring(l, c"__gc".as_ptr(), 4);
            let gc = sys::lua_rawget(l, 2);
            sys::lua_pop(l, 1);
            if gc != sys::LUA_TNIL {
                let msg = b"__gc metamethods are not allowed in the sandbox";
                sys::lua_pushlstring(l, msg.as_ptr() as *const _, msg.len());
                sys::lua_error(l);
            }
        }
        let nargs = sys::lua_gettop(l).min(2);
        sys::lua_pushvalue(l, sys::lua_upvalueindex(1));
        for i in 1..=nargs {
            sys::lua_pushvalue(l, i);
        }
        sys::lua_call(l, nargs, 1);
    }
    1
}

/// Single C entry point shared by every registered closure. Reads its
/// upvalue (a lightuserdata pointing at the `Registered`) and dispatches
/// to the Rust `Fn`, catching panics so an unwinding closure never
/// crosses the `extern "C"` frame.
unsafe extern "C" fn trampoline(l: *mut sys::lua_State) -> c_int {
    let ud = unsafe { sys::lua_touserdata(l, sys::lua_upvalueindex(1)) };
    if ud.is_null() {
        let msg = b"host function setup error: missing upvalue";
        unsafe {
            sys::lua_pushlstring(l, msg.as_ptr() as *const _, msg.len());
            sys::lua_error(l);
        }
        return 0;
    }
    let registered = unsafe { &*(ud as *const Registered) };

    let mut ctx = LuaContext {
        state: l,
        _phantom: PhantomData,
    };

    let result = catch_unwind(AssertUnwindSafe(|| (registered.closure)(&mut ctx)));
    match result {
        Ok(Ok(n)) => n,
        Ok(Err(msg)) => {
            // The closure reported a validation failure. Raising it is
            // this frame's job and no one else's: `lua_error` longjmps
            // straight back to `lua_pcall`, resetting the stack pointer
            // past every frame in between without running a single Rust
            // destructor. Doing that from a nested marshalling helper
            // abandons whatever that helper had already built (a
            // half-filled Vec<PathBuf>, a BTreeMap mid-insert) and jumps
            // past `catch_unwind`'s own frame, which is exactly the
            // foreign-unwind case its guarantee does not cover. Here
            // there is nothing left to drop: lua copies the message
            // bytes on push, so `msg` is released before the jump.
            unsafe { sys::lua_pushlstring(l, msg.as_ptr() as *const _, msg.len()) };
            drop(msg);
            unsafe { sys::lua_error(l) };
            0
        }
        Err(payload) => {
            // The closure panicked. The panic message is already
            // formatted to stderr by the default panic hook; we surface
            // an opaque "panicked" message to lua and abort the pcall
            // via lua_error rather than letting unwinding cross the FFI
            // frame.
            let msg = b"host function panicked";
            unsafe { sys::lua_pushlstring(l, msg.as_ptr() as *const _, msg.len()) };
            // Same reasoning: release the panic payload before the jump
            // rather than stranding it on the abandoned stack.
            drop(payload);
            unsafe { sys::lua_error(l) };
            0
        }
    }
}

fn layout_for(size: usize) -> std::alloc::Layout {
    std::alloc::Layout::from_size_align(size.max(1), 16).unwrap()
}

unsafe extern "C" fn capping_alloc(
    ud: *mut c_void,
    ptr: *mut c_void,
    osize: usize,
    nsize: usize,
) -> *mut c_void {
    let state = unsafe { &*(ud as *const SandboxState) };
    let current = state.live_bytes.get();

    if nsize == 0 {
        if !ptr.is_null() {
            unsafe { std::alloc::dealloc(ptr as *mut u8, layout_for(osize)) };
            state.live_bytes.set(current.saturating_sub(osize));
        }
        return std::ptr::null_mut();
    }

    let after_free = if ptr.is_null() {
        current
    } else {
        current.saturating_sub(osize)
    };
    let proposed = after_free.saturating_add(nsize);
    if proposed > state.memory_cap {
        return std::ptr::null_mut();
    }

    let new = if ptr.is_null() {
        unsafe { std::alloc::alloc(layout_for(nsize)) }
    } else {
        unsafe { std::alloc::realloc(ptr as *mut u8, layout_for(osize), nsize) }
    };
    if !new.is_null() {
        state.live_bytes.set(proposed);
    }
    new as *mut c_void
}

unsafe extern "C" fn instruction_hook(l: *mut sys::lua_State, _ar: *mut sys::lua_Debug) {
    let state_ptr = unsafe { *(sys::lua_getextraspace(l) as *const *mut SandboxState) };
    let state = unsafe { &*state_ptr };

    let total = state
        .instructions
        .get()
        .saturating_add(HOOK_INSTRUCTIONS_PER_FIRE as u64);
    state.instructions.set(total);

    if total > state.instruction_cap {
        // Set the flag before any further C call: lua_pushlstring can
        // itself allocate (and, if the memory cap is tight, fail), but
        // either way the longjmp out of this frame will surface back in
        // `run` and the flag tells `run` the trigger was the
        // instruction cap, not an unrelated runtime error.
        state.instruction_limit_exceeded.set(true);
        let msg = b"instruction limit exceeded";
        unsafe {
            sys::lua_pushlstring(l, msg.as_ptr() as *const _, msg.len());
            sys::lua_error(l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_MIB: usize = 1 << 20;
    const ONE_BILLION: u64 = 1 << 30;

    #[test]
    fn create_and_drop() {
        let sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        drop(sb);
    }

    #[test]
    fn run_a_trivial_script() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.run("local x = 1 + 1").unwrap();
    }

    #[test]
    fn stack_is_empty_after_a_successful_run() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.run("return 1, 2, 3").unwrap();
        let top = unsafe { sys::lua_gettop(sb.state.as_ptr()) };
        assert_eq!(top, 0, "stack not cleared after run");
    }

    #[test]
    fn syntax_error_surfaces_as_syntax() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        let err = sb.run("local x = ").unwrap_err();
        assert!(matches!(err, Error::Syntax), "got {err:?}");
    }

    #[test]
    fn embedded_nul_in_source_is_rejected_locally() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        let err = sb.run("local x = 1\0local y = 2").unwrap_err();
        assert!(matches!(err, Error::SourceContainsNul), "got {err:?}");
    }

    #[test]
    fn memory_cap_blocks_runaway_concat() {
        // Cap small enough that doubling-string concat hits it fast.
        let mut sb = LuaSandbox::create(64 * 1024, ONE_BILLION).expect("create");
        let src = r#"
            local s = "x"
            for _ = 1, 100 do
                s = s .. s
            end
        "#;
        let err = sb.run(src).unwrap_err();
        assert!(matches!(err, Error::MemoryDuringRun), "got {err:?}");
    }

    #[test]
    fn instruction_cap_aborts_infinite_loop() {
        let mut sb = LuaSandbox::create(ONE_MIB, 10_000).expect("create");
        let err = sb.run("while true do end").unwrap_err();
        assert!(matches!(err, Error::InstructionLimit), "got {err:?}");
    }

    #[test]
    fn a_caught_instruction_limit_still_fails_the_run() {
        // open_safe_stdlib nils coroutine.resume; open the raw library
        // so a catch path exists and run() must fail closed on the flag.
        let mut sb = LuaSandbox::create(ONE_MIB, 10_000).expect("create");
        unsafe {
            let l = sb.state.as_ptr();
            sys::luaL_requiref(l, c"coroutine".as_ptr(), sys::luaopen_coroutine, 1);
            sys::lua_pop(l, 1);
        }
        let err = sb
            .run("local ok = coroutine.resume(coroutine.create(function() while true do end end))")
            .unwrap_err();
        assert!(matches!(err, Error::InstructionLimit), "got {err:?}");
        sb.run("local x = 1").expect("the flag resets for the next run");
    }

    #[test]
    fn instruction_counter_resets_between_runs() {
        let mut sb = LuaSandbox::create(ONE_MIB, 200_000).expect("create");
        let busy = r#"
            local n = 0
            for i = 1, 10000 do n = n + i end
        "#;
        sb.run(busy).expect("first run within cap");
        sb.run(busy).expect("second run also within cap (counter reset)");
    }

    #[test]
    fn registered_function_is_callable_and_returns_one_value() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("answer", |ctx| {
            ctx.push_integer(42);
            Ok(1)
        })
        .unwrap();
        sb.run("if answer() ~= 42 then (nil)() end").unwrap();
    }

    #[test]
    fn registered_function_reads_integer_args() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("add", |ctx| {
            let a = ctx.arg_integer(1).unwrap_or(0);
            let b = ctx.arg_integer(2).unwrap_or(0);
            ctx.push_integer(a + b);
            Ok(1)
        })
        .unwrap();
        sb.run("if add(40, 2) ~= 42 then (nil)() end").unwrap();
        sb.run("if add(-5, 5) ~= 0 then (nil)() end").unwrap();
    }

    #[test]
    fn registered_function_reads_and_returns_byte_strings() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("echo", |ctx| {
            let owned = ctx.arg_string(1).unwrap_or(b"").to_vec();
            ctx.push_string(&owned);
            Ok(1)
        })
        .unwrap();
        sb.run("if echo('hello') ~= 'hello' then (nil)() end").unwrap();
        sb.run("if echo('') ~= '' then (nil)() end").unwrap();
    }

    #[test]
    fn registered_function_can_return_multiple_values() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("triple", |ctx| {
            ctx.push_integer(1);
            ctx.push_integer(2);
            ctx.push_integer(3);
            Ok(3)
        })
        .unwrap();
        sb.run(
            "local a, b, c = triple()\n\
             if a ~= 1 or b ~= 2 or c ~= 3 then (nil)() end",
        )
        .unwrap();
    }

    #[test]
    fn registered_function_can_return_zero_values() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("nothing", |_ctx| Ok(0)).unwrap();
        sb.run("local x = nothing(); if x ~= nil then (nil)() end").unwrap();
    }

    #[test]
    fn registered_function_can_push_nil() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("give_nil", |ctx| {
            ctx.push_nil();
            Ok(1)
        })
        .unwrap();
        sb.run("if give_nil() ~= nil then (nil)() end").unwrap();
    }

    #[test]
    fn arg_count_reports_extra_arguments() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("argc", |ctx| {
            ctx.push_integer(ctx.arg_count() as i64);
            Ok(1)
        })
        .unwrap();
        sb.run("if argc() ~= 0 then (nil)() end").unwrap();
        sb.run("if argc(1, 2, 3, 4, 5) ~= 5 then (nil)() end").unwrap();
    }

    #[test]
    fn arg_integer_returns_none_for_a_non_numeric_arg() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("isint", |ctx| {
            ctx.push_integer(if ctx.arg_integer(1).is_some() { 1 } else { 0 });
            Ok(1)
        })
        .unwrap();
        // A table arg can't coerce to integer.
        sb.run("if isint({}) ~= 0 then (nil)() end").unwrap();
        sb.run("if isint(42) ~= 1 then (nil)() end").unwrap();
    }

    #[test]
    fn host_panic_is_caught_and_surfaced_as_lua_error() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("explode", |_ctx| -> Result<i32, String> {
            panic!("synthetic panic to test the FFI panic-catch")
        })
        .unwrap();
        let err = sb.run("explode()").unwrap_err();
        assert!(
            matches!(err, Error::Runtime),
            "panic should surface as Error::Runtime, got {err:?}"
        );
    }

    #[test]
    fn sandbox_is_still_usable_after_a_host_panic() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("explode", |_ctx| -> Result<i32, String> { panic!("nope") }).unwrap();
        sb.register("ok", |ctx| {
            ctx.push_integer(7);
            Ok(1)
        })
        .unwrap();
        let _ = sb.run("explode()"); // expected to error
        // Sandbox state must still be sane: a different registered
        // function is callable and the run completes cleanly.
        sb.run("if ok() ~= 7 then (nil)() end")
            .expect("sandbox unusable after a caught host panic");
    }

    #[test]
    fn registered_function_can_push_boolean() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("yes", |ctx| {
            ctx.push_boolean(true);
            Ok(1)
        })
        .unwrap();
        sb.register("no", |ctx| {
            ctx.push_boolean(false);
            Ok(1)
        })
        .unwrap();
        sb.run(
            "if yes() ~= true then (nil)() end\n\
             if no() ~= false then (nil)() end",
        )
        .unwrap();
    }

    #[test]
    fn arg_string_returns_none_for_a_non_string_arg() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("got_string", |ctx| {
            ctx.push_boolean(ctx.arg_string(1).is_some());
            Ok(1)
        })
        .unwrap();
        // Table arg: not a string, not coercible -- None.
        sb.run("if got_string({}) ~= false then (nil)() end").unwrap();
        // True string: Some.
        sb.run("if got_string('hi') ~= true then (nil)() end").unwrap();
    }

    #[test]
    fn register_under_memory_pressure_returns_error_rather_than_aborting() {
        // Drain almost all of the memory cap, then call register.
        // Without the pcall-protected bootstrap, the lua_setglobal
        // allocation inside register would fire lua's default panic
        // handler (abort()) once the cap was hit. With it, register
        // returns Err cleanly. The load-bearing assertion is that
        // this test simply RUNS TO COMPLETION (no SIGABRT) -- the
        // exact pressure point varies with lua's heap layout, so we
        // accept any reasonable terminating outcome.
        let mut sb = LuaSandbox::create(32 * 1024, ONE_BILLION).expect("create");
        // Run a script that allocates a big string to consume most of
        // the cap. Whatever survives in lua's heap after settop is
        // the leftover budget.
        let _ = sb.run(
            "local big = string.rep and string.rep('x', 20000) \
                              or ('x'):rep(20000) \
                              or ('xxxxxxxxxx'):rep(2000)",
        );
        // string isn't open by default, so above falls back to nil
        // calls; the script errors out. That itself proves no abort.
        // Now hammer register until the cap fires or we cap out at a
        // high count.
        let mut ok = 0usize;
        let mut last_err: Option<Error> = None;
        for i in 0..2000 {
            let name = format!("f{i}");
            match sb.register(&name, |_ctx| Ok(0)) {
                Ok(()) => ok += 1,
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }
        // Either every register succeeded (the cap was not tight
        // enough) or some Err appeared -- both are fine; what
        // matters is no SIGABRT.
        eprintln!("registered {ok} closures, terminating err = {last_err:?}");
    }

    #[test]
    fn drop_releases_registered_closure_storage() {
        // Catches a Drop::drop body that is silently a no-op: if
        // `LuaSandbox::drop` ever stops walking `self.registered`
        // and reclaiming each Box<Registered>, the captured
        // DropFlag below never sets, the assertion fires.
        use std::rc::Rc;
        struct DropFlag(Rc<Cell<bool>>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let flag = Rc::new(Cell::new(false));
        {
            let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
            let captured = DropFlag(flag.clone());
            sb.register("hold", move |_ctx| {
                // The closure owns `captured`; the existence of this
                // reference inside the captured environment keeps
                // DropFlag alive until the closure is freed.
                let _ = &captured;
                Ok(0)
            })
            .unwrap();
            // sb drops here
        }
        assert!(
            flag.get(),
            "LuaSandbox::drop must drop the boxed registered closure",
        );
    }

    #[test]
    fn captured_state_persists_across_calls() {
        use std::cell::Cell;
        use std::rc::Rc;
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        let counter = Rc::new(Cell::new(0_i64));
        let counter_for_closure = counter.clone();
        sb.register("inc", move |ctx| {
            counter_for_closure.set(counter_for_closure.get() + 1);
            ctx.push_integer(counter_for_closure.get());
            Ok(1)
        })
        .unwrap();
        sb.run("if inc() ~= 1 then (nil)() end").unwrap();
        sb.run("if inc() ~= 2 then (nil)() end").unwrap();
        sb.run("if inc() ~= 3 then (nil)() end").unwrap();
        assert_eq!(counter.get(), 3, "host-side counter mismatched");
    }

    #[test]
    fn register_rejects_a_name_containing_a_nul_byte() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        let err = sb.register("bad\0name", |_ctx| Ok(0)).unwrap_err();
        assert!(matches!(err, Error::SourceContainsNul), "got {err:?}");
        // The rejection is local: nothing was handed to lua, so the
        // sandbox is untouched and still usable.
        sb.register("good", |ctx| {
            ctx.push_integer(1);
            Ok(1)
        })
        .expect("register after a rejected name");
        sb.run("if good() ~= 1 then (nil)() end").unwrap();
    }

    #[test]
    fn re_registering_a_name_dispatches_to_the_newest_closure() {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.register("which", |ctx| {
            ctx.push_integer(1);
            Ok(1)
        })
        .unwrap();
        sb.run("if which() ~= 1 then (nil)() end").unwrap();
        sb.register("which", |ctx| {
            ctx.push_integer(2);
            Ok(1)
        })
        .unwrap();
        sb.run("if which() ~= 2 then (nil)() end").unwrap();
    }

    #[test]
    fn every_registration_of_a_name_drops_at_teardown() {
        use std::rc::Rc;
        struct DropCount(Rc<Cell<usize>>);
        impl Drop for DropCount {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let count = Rc::new(Cell::new(0usize));
        {
            let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
            for _ in 0..3 {
                let held = DropCount(count.clone());
                sb.register("shadowed", move |_ctx| {
                    let _ = &held;
                    Ok(0)
                })
                .unwrap();
            }
            assert_eq!(
                count.get(),
                0,
                "a shadowed closure must stay alive until the sandbox drops",
            );
        }
        assert_eq!(
            count.get(),
            3,
            "every registration under a name must drop, not just the last",
        );
    }

    #[test]
    fn memory_charges_persist_across_runs() {
        // The cap is sandbox-wide, not per-run: globals a run leaves
        // behind still count against the next one. A `live_bytes` reset
        // in `run` would make the loop below never refuse.
        const CAP: usize = 256 * 1024;
        let keep = |n: usize| {
            format!("local t = {{}}\nfor i = 1, 2000 do t[i] = i end\n_ENV.keep{n} = t")
        };

        let mut sb = LuaSandbox::create(CAP, ONE_BILLION).expect("create");
        let mut refused_at = None;
        for n in 0..64 {
            if let Err(e) = sb.run(&keep(n)) {
                assert!(matches!(e, Error::MemoryDuringRun), "got {e:?}");
                refused_at = Some(n);
                break;
            }
        }
        let refused_at = refused_at.expect("accumulated globals must eventually hit the cap");
        assert!(refused_at > 0, "one table alone should fit under the cap");

        // Same first script, fresh sandbox, same cap: the refusal above
        // came from what earlier runs left alive, not from one script
        // being too big on its own.
        let mut fresh = LuaSandbox::create(CAP, ONE_BILLION).expect("create");
        fresh.run(&keep(0)).expect("one table fits in a fresh sandbox");
    }
}
