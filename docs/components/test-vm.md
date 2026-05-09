# test-vm

**Layer:** Test infrastructure
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

qemu-based test harness for kernel-touching integration tests. Snapshot-based for fast restore between tests. Used by `pkg-sandbox`, `pkg-gc`, `pkg-install`, `compose-fhs`, `compose-disk`, `triggers-runner` test suites.

## Position in architecture

- **Depends on:** qemu (system dependency).
- **Depended on by:** test suites of all kernel-touching components.

## Public API surface (planned)

```rust
pub struct Vm {
    pub base_image: PathBuf,
    pub snapshot_name: String,
}

pub fn boot(base_image: &Path) -> Result<Vm, Error>;

impl Vm {
    pub fn snapshot(&mut self, name: &str) -> Result<(), Error>;
    pub fn restore(&mut self, name: &str) -> Result<(), Error>;
    pub fn exec(&mut self, cmd: &str) -> Result<ExecResult, Error>;
    pub fn copy_to(&mut self, src: &Path, dest: &Path) -> Result<(), Error>;
    pub fn copy_from(&mut self, src: &Path, dest: &Path) -> Result<(), Error>;
    pub fn shutdown(self) -> Result<(), Error>;
}
```

## Key invariants

- Test isolation: each test starts from a known snapshot, so test order doesn't matter.
- Performance: snapshot restore must be sub-second for the harness to be tolerable in CI.
- Multi-arch: harness supports x86_64 and aarch64 base images.

## Test requirements

- **Self-tests:** harness functionality (snapshot, restore, exec, copy) works on Fedora and Alpine base images.
- **Performance:** snapshot restore under 1 second.

## Acceptance criteria for MVP

- [ ] Harness boots a base image, runs commands, returns output.
- [ ] Snapshot/restore works and is fast.
- [ ] Multi-arch (x86_64 + aarch64) supported.
- [ ] CI integration: tests using this harness run cleanly.
