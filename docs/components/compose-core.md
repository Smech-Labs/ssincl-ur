# compose-core

**Layer:** Composition
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Defines the `Composer` trait and the shared composition pipeline. All four backends (`compose-fhs`, `compose-slice`, `compose-oci`, `compose-disk`) implement against this surface.

## Position in architecture

- **Depends on:** pkg-format, pkg-resolve, pkg-sign, triggers-runner. (pkg-payload is consumed by each backend during `write_files`, not by `compose-core` directly.)
- **Depended on by:** compose-fhs, compose-slice, compose-oci, compose-disk.

## Public API surface

```rust
pub trait Composer {
    fn write_files(&mut self, closure: &Closure) -> Result<(), Error>;
    fn apply_drops(&mut self, closure: &Closure) -> Result<(), Error>;  // sysusers/tmpfiles/preset/factory
    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, Error>;
    fn finalize(self) -> Result<CompositionOutput, Error>;
}

pub enum TriggerMode { Online, Prebake }

pub fn compose<C: Composer>(
    composer: C,
    closure: Closure,
    mode: TriggerMode,
    repo: &RepoIndex,
    trusted_keys: &[pkg_sign::PublicKey],
) -> Result<CompositionOutput, Error>;
```

The `compose()` function runs the shared pipeline:

```
verify each .pkg-meta signature
materializer.write_files()        // per-file payload hashes verified here
materializer.apply_drops()
materializer.run_triggers(mode)
materializer.finalize()
```

Verification split:

- **Manifest signature** (step 1) is verified by `compose-core` itself
  against the caller-supplied `trusted_keys` trust anchor, before any
  composer method runs. Three failure modes:
  `Error::ManifestMissing` (closure references a `Selected` not in
  `repo`), `Error::SignatureUntrusted` (manifest's signing key is not
  in `trusted_keys`), and `Error::SignatureInvalid` (signature bytes
  malformed or do not verify against the manifest's canonical bytes).
  Removals and the old side of upgrades are not verified -- composition
  only needs trusted bytes for the input side.
- **Per-file payload hashes** (step 2) are verified by the backend
  implementation's own use of `pkg-payload::PayloadReader`
  (`extract_to` / `verify_only`) during `write_files`. The trait
  keeps the single-argument `write_files(&Closure)` shape; an
  `extract_to(Ok)` is the per-file verification signal.
- **Fetch** -- pulling `.pkg-meta` and `.pkg-data` bytes off the
  network or local cache -- is the caller's responsibility. The
  `RepoIndex` is passed in already populated; the backend
  implementation owns its own `pkg-payload::Read` source.

`mode` is chosen by the caller (FHS install passes `Online`; the
three offline backends pass `Prebake`). `trusted_keys` is populated
from the caller's trust source (TUF targets, BDFL keystore,
sigstore, ...); `compose-core` does not fetch keys, does not assume
a key store, and does not embed defaults.

## Key invariants

- All four backends produce a deterministic output given the same closure.
- Verification before any state mutation: no partial composition leaks.
- `apply_drops` handles sysusers.d, tmpfiles.d, systemd-preset, factory in a backend-defined way.
- Online vs prebaked trigger timing is the backend's responsibility, but `compose-core` tells it which.

## Test requirements

- **Unit:** the trait surface; pipeline orchestration.
- **Integration:** each backend produces correct output for a small fixture closure.
- **Determinism:** same closure -> same output bytes (per backend).

## Acceptance criteria for MVP

- [ ] All four composition backends implement the trait correctly.
- [ ] Pipeline catches verification failures before mutation.
- [ ] Coverage >=90%.
