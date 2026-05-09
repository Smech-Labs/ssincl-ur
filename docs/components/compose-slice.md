# compose-slice

**Layer:** Composition
**Sizing:** M (~5 weeks)
**Status:** Not started

## Purpose

Builds an immutable, signed erofs slice from a package closure. Slices are the recommended deployment target for atomic, rollback-capable systems. Stackable but conservative -- base + N additive slices, each path owned by exactly one slice.

## Position in architecture

- **Depends on:** compose-core, pkg-sign, triggers-runner (for prebake).
- **Depended on by:** compose-disk (which composes a disk image around one or more slices), compose-oci (when sourced from slices), pkg-cli.

## Public API surface (planned)

```rust
pub struct SliceComposer {
    pub staging_dir: PathBuf,
    pub mode: SliceMode,                  // Base | Additive { base: SliceRef }
}

pub fn open(staging_dir: &Path, mode: SliceMode) -> Result<SliceComposer, Error>;

impl Composer for SliceComposer { /* ... */ }

pub fn build_erofs(staging_dir: &Path, output: &Path) -> Result<SliceManifest, Error>;
pub fn sign_slice(slice: &Path, key: &PrivateKey) -> Signature;
```

## Key invariants

- Triggers run during composition (prebake mode), against the staged tree, in a sandbox.
- Generated cache files (ldconfig, icon, font, etc.) are part of the erofs and hashed in.
- Output is deterministic: same closure -> byte-identical erofs.
- Additive slices: every path the slice owns must NOT be present in the base (compose-time conflict check).

## Test requirements

- **Unit:** mode handling, conflict detection.
- **Integration:** compose a slice, mount the erofs, verify all expected files present with correct hashes.
- **Reproducibility:** same closure produces byte-identical erofs.
- **Conflict detection:** an additive slice that overlaps the base must fail compose.

## Acceptance criteria for MVP

- [ ] Compose a base slice from a closure; mount and verify.
- [ ] Compose an additive slice on top; verify both mountable together via overlayfs.
- [ ] Reproducibility test passes (run twice, byte-compare).
- [ ] Coverage >=90%.

## References

- erofs-utils for image creation.
- Linux mainline erofs since 5.4.
