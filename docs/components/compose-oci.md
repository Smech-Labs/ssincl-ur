# compose-oci

**Layer:** Composition
**Status:** Implementing (~80%); `api_stable = false`. See [`STATUS.toml`](../../compose-oci/STATUS.toml).

## Purpose

Produces an OCI-spec-compliant container image from a package closure or a stack of slices. Per-slice layer when sourced from slices; merged single layer when composing from a flat package set. Only the merged mode is implemented.

## Position in architecture

- **Depends on:** compose-core (the `Composer` pipeline, `extract_closure`, `record_installed`, `run_prebake_triggers`), pkg-install (`PayloadStore`), pkg-resolve (`RepoIndex`); externals `tar`, `sha2`, `serde_json`. compose-slice is not a dependency: `Merged` needs nothing from it, and `PerSlice` would bring it back. triggers-runner is reached only through compose-core.
- **Depended on by:** pkg-cli (`pkg compose oci` and the `[oci]` composition descriptor route). repo-server does not consume it.

Registry distribution is out of scope: this crate writes an image, it does not push one. Distribution happens on the remote end, by the repo server (mirror).

## Public API surface

```rust
pub enum OciLayout { PerSlice, Merged }
pub enum OciArtifact { ImageLayout /* default */, RootfsTarGz }

pub struct OciComposer<'r, 's> {
    pub spec: ImageSpec,
    pub artifact: OciArtifact,
    /* staging_dir, output, payload seam */
}
impl OciComposer<'_, '_> { pub fn output_path(&self) -> &Path; }
impl Composer for OciComposer<'_, '_> { /* write_files, apply_drops, run_triggers, finalize */ }

pub fn open_at<'r, 's>(staging_dir: &Path, output: &Path, layout: OciLayout,
                       repo: &'r RepoIndex, store: &'s dyn PayloadStore)
    -> Result<OciComposer<'r, 's>, Error>;

pub struct ImageSpec { architecture, os, env, cmd, labels, ref_name }  // Default: amd64, linux, /bin/bash, "latest"
pub fn oci_arch(machine: &str) -> &str;        // x86_64 -> amd64, aarch64 -> arm64
pub fn read_layer_digest(root: &Path) -> Result<String, Error>;
pub fn image_manifest(root: &Path) -> Result<Blob, Error>;  // the index's non-artifact manifest
pub fn attach_referrer(root: &Path, subject: &Blob, artifact_type: &str,
                       content_media_type: &str, content: &[u8]) -> Result<Blob, Error>;
    // OCI 1.1 artifact manifest (empty config, one layer, `subject`), listed in
    // index.json with its artifactType; idempotent for identical bytes
pub struct Blob { pub digest: String, pub size: u64 }

pub mod bundle {
    pub struct BundleSpec { args, env, cwd, hostname, terminal, rootless }
    pub fn unpack(image_root: &Path, layer_digest: &str, bundle: &Path, spec: &BundleSpec)
        -> Result<PathBuf, Error>;             // image layout -> runtime bundle (config.json + rootfs/)
}

pub enum Error { UnsupportedLayout, Io, Json, OutputInsideStaging,
                 BadDigest,       // not "sha256:" + 64 lowercase hex
                 DigestMismatch,  // bundle::unpack: layer blob does not hash to its digest
                 NonUtf8Path }
pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;
```

`open_at` replaces the planned `open(layout)`: a closure carries manifest references, not payload bytes, so extraction needs the `repo` + `PayloadStore` seam that compose-slice and compose-fhs use. With the default `OciArtifact::ImageLayout`, `finalize` writes an OCI image-layout directory (`oci-layout`, `index.json`, `blobs/sha256/`) at `output`; with `RootfsTarGz` it writes the merged layer as one gzip tar (a WSL distribution) and does not read `spec`. `bundle::unpack` re-hashes the layer blob before extracting it.

Not implemented: `PerSlice` layout (refused at `open_at` with `Error::UnsupportedLayout`).

## Key invariants

- Output is an OCI image layout: every blob filename equals the sha256 of its own bytes; index -> manifest -> config resolve to real blobs; mediaTypes are the OCI v1 ones. Conformance is checked structurally and by a real runtime (crun), not by an independent validator.
- The layer is zstd-compressed (`application/vnd.oci.image.layer.v1.tar+zstd`) with pkg-payload's pinned framing (multithreaded, fixed job size and overlap), so its bytes do not depend on the worker count. The layer descriptor digest is over the compressed bytes and the config `diff_id` over the uncompressed tar; one writing pass computes both. A `RootfsTarGz` artifact stays gzip, which is what WSL reads.
- Deterministic: the layer tar dates every entry `compose_core::STAGED_EPOCH_SECS` (1), the epoch prebake dated the trigger inputs to -- fc-cache records directory mtimes, and any other value ships every font cache stale -- with empty owner names, entries sorted by path (parents before children); permission bits and owners are carried over, with the composing process's own ids written as 0 (inside `pkg compose`'s user namespace that is root, and a file staged with its manifest's non-root owner keeps it, so util-linux's setgid-tty `wall` is never written setgid root). Directories no package declares take the process umask, so `pkg compose` pins it to 022 before composing (the dispatcher units' own value); a hand-run compose matches a dispatcher one. The config omits `created`. The same closure composes to the same manifest digest and a byte-identical `index.json`.
- Device nodes, fifos and sockets are not put in the layer; the runtime supplies `/dev`. Non-UTF-8 staged paths are refused.
- The package database (`var/lib/pkg/installed/`) is recorded before prebake and lives inside the layer, so `pkg` in the container sees its own packages.
- Triggers are pre-baked during composition (`TriggerMode::Prebake`) over the staged tree, so their caches are inside the layer digest. An `Online` request is a no-op.
- `output` must not be inside `staging_dir`; `open_at` refuses it.
- `PerSlice` is refused by name rather than silently composed as `Merged`. The planned "layer hashes match slice hashes" invariant is unanswered: slice digests are over erofs bytes, OCI layer digests over tar bytes.

## Test requirements

- **Unit:** layout selection, manifest emission, layer ordering.
- **Spec conformance:** structural checks of the layout (blob digests, descriptor resolution, diff_id). No OCI validator (skopeo, oci-image-tool) is packaged -- both are Go.
- **Integration:** run the image under a real OCI runtime; verify the container starts and expected files are present. crun stands in for podman (Go, unpackageable here); podman shells out to the same runtime. `tests/runtime.rs` is `#[ignore]`d; run it with `COMPOSE_OCI_IMAGE=<image layout> cargo test -p compose-oci --test runtime -- --ignored` (`COMPOSE_OCI_CRUN` overrides `crun` on PATH). Under `--ignored` a missing `COMPOSE_OCI_IMAGE` fails the tests rather than skipping them.

## Acceptance criteria for MVP

- [x] Compose OCI image from a closure; a real runtime runs it (crun: a shell and `pkg --version` inside `container-base`).
- [ ] Compose OCI image from a slice stack (per-slice layer mode); runtime run succeeds.
- [ ] Output validates against OCI spec with an independent validator (structural checks only today).
- [ ] Coverage >=90% (measured 88.5% lines, 80.3% regions, 2026-09-24).

## References

- OCI image spec: https://github.com/opencontainers/image-spec
- OCI runtime spec (bundle format): https://github.com/opencontainers/runtime-spec
