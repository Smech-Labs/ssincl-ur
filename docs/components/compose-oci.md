# compose-oci

**Layer:** Composition
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Produces an OCI-spec-compliant container image from a package closure or a stack of slices. Per-slice layer when sourced from slices; merged single layer when composing from a flat package set.

## Position in architecture

- **Depends on:** compose-core, compose-slice (for slice -> layer conversion), triggers-runner.
- **Depended on by:** pkg-cli, repo-server (for OCI registry hosting).

## Public API surface (planned)

```rust
pub struct OciComposer {
    pub layout: OciLayout,            // PerSlice | Merged
    pub registry_target: Option<RegistryRef>,
}

pub fn open(layout: OciLayout) -> OciComposer;

impl Composer for OciComposer { /* ... */ }

pub fn write_image(image: &OciImage, dest: &Path) -> Result<(), Error>;
pub fn push(image: &OciImage, registry: &RegistryRef) -> Result<(), Error>;
```

## Key invariants

- Output validates against the OCI image-spec.
- Triggers pre-baked during composition.
- Per-slice layer mode: each slice maps to one OCI layer; layer hashes match slice hashes.
- Merged mode: single layer for the whole closure.

## Test requirements

- **Unit:** layout selection, manifest emission, layer ordering.
- **Spec conformance:** validate output against OCI image-spec.
- **Integration:** run image via podman; verify container starts and expected files present.

## Acceptance criteria for MVP

- [ ] Compose OCI image from a closure; podman run succeeds.
- [ ] Compose OCI image from a slice stack (per-slice layer mode); podman run succeeds.
- [ ] Output validates against OCI spec.
- [ ] Coverage >=90%.

## References

- OCI image spec: https://github.com/opencontainers/image-spec
- skopeo for spec validation.
