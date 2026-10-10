# pkg-lua

**Layer:** Build
**Sizing:** M (~3 weeks)
**Status:** Stable (100%); API stable. Both caps, the sealed environment, `HostApi` and the escape suite all ship.

## Purpose

Hand-bound lua-5.4 sandbox for autobuilder escape hatches. Direct C API binding (NOT mlua) -- smaller dep surface, full sandbox control, single fixed Lua version.

## Position in architecture

- **Depends on:** lua-5.4 C library (statically linked or vendored).
- **Depended on by:** autobuilder-core (classify-time `overrides.lua`), pkg-build (`Phase::Lua`), version-line (version snippets; upstream-watcher reaches it through version-line). No probe crate depends on it.

## Public API surface

```rust
pub struct LuaSandbox { /* opaque; wraps lua_State* */ }
pub struct LuaContext<'a> { /* the call frame a host function sees */ }
#[non_exhaustive]
pub enum Error {
    // Syntax / Runtime carry lua's message when the error object is a
    // string (never __tostring), cut to MAX_ERROR_MESSAGE bytes.
    Syntax(String), Runtime(String),
    Memory, MemoryDuringRun, InstructionLimit,
    SourceContainsNul, NameContainsNul, Internal(i32),
}
pub const MAX_ERROR_MESSAGE: usize = 1024;

impl LuaSandbox {
    pub fn create(memory_cap: usize, instruction_cap: u64) -> Result<Self, Error>;
    pub fn open_safe_stdlib(&mut self) -> Result<(), Error>;
    pub fn register<F>(&mut self, name: &str, f: F) -> Result<(), Error>
    where
        F: Fn(&mut LuaContext<'_>) -> Result<i32, String> + 'static;
    pub fn run(&mut self, source: &str) -> Result<(), Error>;
    pub fn install_host_api<H: HostApi + 'static>(
        &mut self,
        host: Rc<RefCell<H>>,
    ) -> Result<(), Error>;
}

// Argument reads and return pushes for a registered host function.
impl LuaContext<'_> {
    pub fn arg_count(&self) -> i32;
    pub fn arg_integer(&self, idx: i32) -> Option<i64>;
    pub fn arg_string(&self, idx: i32) -> Option<&[u8]>;
    pub fn push_integer(&mut self, n: i64);
    pub fn push_string(&mut self, s: &[u8]);
    pub fn push_nil(&mut self);
    pub fn push_boolean(&mut self, b: bool);
    pub fn push_new_table(&mut self, array_hint: i32, record_hint: i32);
    pub fn set_field(&mut self, table_idx: i32, name: &CStr);
    pub fn raw_seti(&mut self, table_idx: i32, n: i64);
}

// the Rust->Lua API surface, installed as globals by install_host_api
pub trait HostApi {
    fn source_tree(&self) -> Vec<FileEntry>;       // read-only file listing
    fn detected_systems(&self) -> Vec<String>;
    fn emit_package(&mut self, name: &str, files: &[PathBuf], deps: &Deps);
    fn emit_warning(&mut self, msg: &str);
    fn emit_license(&mut self, spdx: &str, files: &[PathBuf]);
}
```

`register`'s closure returns `Result<i32, String>`, not a bare `i32`. That
is load-bearing, not stylistic: raising a Lua error longjmps back to
`lua_pcall`, discarding every intervening Rust frame without running its
destructors, and the guarantee `catch_unwind` gives does not extend across
it. Host functions therefore return `Err(msg)` and only the trampoline
frame adjacent to the C caller -- which has nothing live to drop -- raises
it. See `sandbox.rs`.

The same rule covers `LuaContext`. Its allocating methods (`push_string`,
`push_new_table`, `set_field`, `raw_seti`, and `arg_string`'s
number-to-string coercion) run inside a `lua_pcall`'d thunk that owns
nothing, and every push reserves its stack slots first. When lua refuses
an operation (memory cap, full stack, a target slot that is not a table),
the method does not return: it unwinds the closure like a panic, so its
locals drop, and the trampoline raises afterwards. A refusal caused by the
memory cap still surfaces from `run` as `MemoryDuringRun`. `set_field` and
`raw_seti` never run metamethods. The `arg_*` accessors see only
`1..=arg_count`. The trampoline rejects a result count outside
`0..=lua_gettop`.

## Key invariants

- The Lua sandbox starts EMPTY: no `io`, `os`, `debug`, `package`, `require`, `loadfile` etc. Only the registered Rust functions are reachable.
- Memory cap enforced via `lua_setallocf` (allocation function refuses past N bytes).
- Instruction cap enforced via debug hook firing every K instructions.
- No way for Lua scripts to spawn processes, open files, or make network calls.
- The unsafe-stdlib translation units (`ldblib.c`, `liolib.c`, `loadlib.c`,
  `loslib.c`, `linit.c`) are excluded from the vendored build, so their
  `luaopen_*` entry points are not even linkable -- the sandbox is closed at
  the link step, not only at runtime.
- No `lua_error` is raised from a frame with live Rust locals. Only the
  `extern "C"` trampoline and the protected-call thunks, none of which own
  anything, raise, so no destructor is skipped by the longjmp.
- `HostApi` marshalling runs no script code: deps tables are read with
  `lua_rawget`, so `__index` never fires. File lists must be sequences
  (every key in `1..=#t`) and arrive in index order. Deps keys must be
  non-empty strings.
- String hashes use a fixed seed (`luai_makeseed` defined to 0 in
  `build.rs`), so `pairs` order is identical across runs. Hash flooding is
  moot under the caps; reproducible builds are not.

## The safe stdlib

`open_safe_stdlib` is opt-in. It opens `base`, `coroutine`, `math`,
`string`, `table` and `utf8`, then closes the routes that would defeat the
caps or the sealed environment:

- `load`, `loadfile`, `dofile` are nil: code loading.
- `pcall`, `xpcall`, `coroutine.resume` are nil. They catch the
  instruction hook's error, so a loop around them never ends.
  `coroutine.wrap` re-raises and stays. As a backstop, `run` returns
  `InstructionLimit` whenever the hook fired, even if the script caught it.
- `print` is nil: `emit_warning` is the output channel.
- `setmetatable` refuses a metatable with a `__gc` field. lua runs
  finalizers with hooks disabled, so a looping `__gc` would hang `run` or
  the sandbox's `Drop`. Scripts cannot create userdata, so this closes the
  only way in.
- The vendored `lstrlib.c` carries one local patch
  (`vendor/patches/0001-lstrlib-bound-match-steps.patch`, listed in
  `vendor/VENDOR.toml`): pattern matching raises "pattern too complex"
  after 1e7 steps per call or `gmatch` step. Backtracking runs in C, where
  the instruction hook never fires.

The instruction cap counts VM instructions, not time. One C library call
is one step, so a caller that needs a hard wall-clock bound keeps an
external timeout.

## Test requirements

- **Unit:** registration, invocation, return-value marshaling.
- **Sandbox escape tests:** attempts to access `io`, spawn processes, etc. all fail.
- **Resource caps:** memory exhaustion and instruction-count abort tests.
- **Cap escapes through C:** `__gc`, coroutines and pattern backtracking, each run under a watchdog so a regression fails instead of hanging.
- **Crash safety:** Lua panics don't take down the Rust host.

## Acceptance criteria for MVP

- [x] Lua sandbox supports the full HostApi surface.
- [x] All sandbox-escape attempts in the test suite blocked.
- [x] Memory and instruction caps enforced.
- [x] Coverage >=90%.

## Why not mlua

- Smaller dep surface (a few hundred lines of Rust + C library vs ~1MB+ wrapper crate).
- Full control of sandbox setup; no opinion-conflicts with mlua's safety abstractions.
- Single fixed Lua version (5.4) -- no version-negotiation logic.
- Lower API surface to audit for trust-path purposes.
