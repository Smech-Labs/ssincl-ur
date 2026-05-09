# pkg-lua

**Layer:** Build
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

Hand-bound lua-5.4 sandbox for autobuilder escape hatches. Direct C API binding (NOT mlua) -- smaller dep surface, full sandbox control, single fixed Lua version.

## Position in architecture

- **Depends on:** lua-5.4 C library (statically linked or vendored).
- **Depended on by:** autobuilder-core, autobuilder-probes (probes can use Lua for edge cases).

## Public API surface (planned)

```rust
pub struct LuaSandbox { /* opaque; wraps lua_State* */ }

pub fn create(memory_cap: usize, instruction_cap: u64) -> Result<LuaSandbox, Error>;

impl LuaSandbox {
    pub fn register<F>(&mut self, name: &str, f: F) where F: Fn(&mut LuaContext) -> i32;
    pub fn run(&mut self, source: &str) -> Result<(), Error>;
}

// the Rust->Lua API surface (registered into every sandbox)
pub trait HostApi {
    fn source_tree(&self) -> Vec<FileEntry>;       // read-only file listing
    fn detected_systems(&self) -> Vec<String>;
    fn emit_package(&mut self, name: &str, files: &[PathBuf], deps: &Deps);
    fn emit_warning(&mut self, msg: &str);
    fn emit_license(&mut self, spdx: &str, files: &[PathBuf]);
}
```

## Key invariants

- The Lua sandbox starts EMPTY: no `io`, `os`, `debug`, `package`, `require`, `loadfile` etc. Only the registered Rust functions are reachable.
- Memory cap enforced via `lua_setallocf` (allocation function refuses past N bytes).
- Instruction cap enforced via debug hook firing every K instructions.
- No way for Lua scripts to spawn processes, open files, or make network calls.

## Test requirements

- **Unit:** registration, invocation, return-value marshaling.
- **Sandbox escape tests:** attempts to access `io`, spawn processes, etc. all fail.
- **Resource caps:** memory exhaustion and instruction-count abort tests.
- **Crash safety:** Lua panics don't take down the Rust host.

## Acceptance criteria for MVP

- [ ] Lua sandbox supports the full HostApi surface.
- [ ] All sandbox-escape attempts in the test suite blocked.
- [ ] Memory and instruction caps enforced.
- [ ] Coverage >=90%.

## Why not mlua

- Smaller dep surface (a few hundred lines of Rust + C library vs ~1MB+ wrapper crate).
- Full control of sandbox setup; no opinion-conflicts with mlua's safety abstractions.
- Single fixed Lua version (5.4) -- no version-negotiation logic.
- Lower API surface to audit for trust-path purposes.
