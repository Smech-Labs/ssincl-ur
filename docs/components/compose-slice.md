# compose-slice

**Layer:** Composition
**Sizing:** M (~5 weeks)
**Status:** Implementing

## Purpose

Builds an immutable erofs slice from a package closure; `sign_slice` can sign the image. Slices are the recommended deployment target for atomic, rollback-capable systems. Stackable but conservative -- base + N additive slices, each path owned by exactly one slice.

## Position in architecture

- **Depends on:** compose-core, pkg-sign, triggers-runner (for prebake); pkg-install (re-uses `PayloadStore` -- see the payload seam note below), pkg-payload (extraction), pkg-format (`Manifest`), pkg-resolve (`Closure`/`RepoIndex`/`Selected`).
- **Depended on by:** pkg-cli (`pkg compose slice`). compose-disk and compose-oci do not link it.

## Public API surface

```rust
pub struct SliceComposer<'r, 's> { /* staging_dir, mode, output, repo, store */ }

pub enum SliceMode {
    Base,
    Additive { base: SliceRef },
}

pub struct SliceRef { /* owned-path set, built from a base SliceManifest */ }

impl SliceRef {
    pub fn from_manifest(m: &SliceManifest) -> Self;
}

pub struct SliceManifest {
    pub entries: BTreeMap<PathBuf, String>,   // rel path -> "sha256:<hex>" | "symlink:<target>"
    pub erofs_sha256: String,
    pub erofs_size: u64,
}

pub fn open<'r, 's>(
    staging_dir: &Path,
    mode: SliceMode,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<SliceComposer<'r, 's>, Error>;

pub fn open_at<'r, 's>(
    staging_dir: &Path,
    output: &Path,
    mode: SliceMode,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<SliceComposer<'r, 's>, Error>;

impl<'r, 's> Composer for SliceComposer<'r, 's> { /* ... */ }

pub fn build_erofs(staging_dir: &Path, output: &Path) -> Result<SliceManifest, Error>;
pub fn sign_slice(slice: &Path, key: &PrivateKey) -> Result<Signature, Error>;
```

`repo` and `store` are the payload seam: `Composer::write_files(&Closure)` needs payload bytes, and a `Closure` only carries manifest refs. The shape mirrors compose-fhs's `open(state_root, repo, store)` -- the original sketch (`open(staging_dir, mode)`) is incompatible with the trait. `PayloadStore` is re-used from `pkg-install` so both backends share one trait rather than duplicating it; the dependency cost is small and the trait surface is exactly the one `pkg-payload::open` expects to be fed.

`sign_slice` is fallible (reading the built image off disk to sign it can fail); the signature is over the raw erofs bytes via `pkg_sign::sign_bytes`.

**Not wired in production.** The only caller, `pkg compose slice`, composes in `SliceMode::Base` and writes an unsigned image: it takes no signing key and no base slice, and `finalize` returns only the artifact path, so `SliceManifest`, `SliceRef::from_manifest`, `sign_slice` and additive mode are reachable from tests alone. Wiring `--sign-key` / `--base` waits for a consumer (a slice verifier or stacker).

`open` derives the erofs output path as a sibling of `staging_dir` (`<parent>/<name>.erofs`) so the image is never nested inside the directory being imaged. `open_at` takes the output path literally instead, and refuses one inside `staging_dir` (`Error::OutputInsideStaging`, checked on resolved paths through `compose_core::path_within`). `pkg compose slice` uses `open_at`: its `--output` is the image, and the tree is staged at `--output` with its extension replaced by `.staging`, as for the oci, image and squashfs subcommands, so a descriptor's default `<name>.erofs` is the file written. `CompositionOutput.artifact` points at the image. `SliceComposer::output_path()` exposes it pre-finalize for callers that need the path early.

## apply_drops scope

Drops (sysusers.d, tmpfiles.d, systemd-preset, factory) ship as ordinary files in package payloads and are already in the staged tree after `write_files`. The MVP `apply_drops` is a no-op: the staged drop files bake into the erofs as-is, which is sufficient for the base/additive mount+verify acceptance criteria. Pre-populating `/etc` and `/var` from them so a slice is self-contained at first boot is a tracked post-MVP refinement (see `compose-slice/STATUS.toml`); systemd activation against a mounted slice handles drops the same way an FHS install does.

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
