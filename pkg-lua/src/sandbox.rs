//! Safe wrapper around a single lua-5.4 sandbox.
//!
//! [`LuaSandbox::create`] returns a freshly-built lua state with two
//! resource caps and an empty global environment. No standard library
//! is opened; lua scripts see an empty `_G` and can rely only on the
//! lua language itself (numbers, strings, tables, control flow) plus
//! whatever host functions the caller will register in a later API
//! (forthcoming).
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
use std::ptr::NonNull;

pub struct LuaSandbox {
    state: NonNull<sys::lua_State>,
    sandbox_state: NonNull<SandboxState>,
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
    #[error("memory cap reached during sandbox creation")]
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
        })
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
            sys::lua_close(self.state.as_ptr());
            drop(Box::from_raw(self.sandbox_state.as_ptr()));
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
    fn instruction_counter_resets_between_runs() {
        let mut sb = LuaSandbox::create(ONE_MIB, 200_000).expect("create");
        let busy = r#"
            local n = 0
            for i = 1, 10000 do n = n + i end
        "#;
        sb.run(busy).expect("first run within cap");
        sb.run(busy).expect("second run also within cap (counter reset)");
    }
}
