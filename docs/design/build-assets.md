# Build assets

Bulky binary artifacts produced by deterministic recipes and consumed by toolchain components -- typically for testing, occasionally for composition. test-vm needs a qcow2 base image; pkg-build will eventually need cross-compile sysroots; pkg-sandbox may want known-shape test ELFs for escape verification; compose-disk will want golden reference images. Same lifecycle each time; this doc captures it once.

## What counts as a build asset

- Produced by a deterministic recipe (same recipe + same inputs -> byte-identical output).
- Bulky enough that committing it to git would bloat the tree (typically >1 MB; often hundreds of MB or several GB).
- Consumed by toolchain components, usually for testing or composition.

What does *not* count:

- Small test fixtures (text or small binaries <1 MB) -- those live in `test-corpus/` and are committed in full.
- `Cargo.lock` and similar lockfiles -- those are source-of-truth, not generated.
- Output of `compose-*` (FHS install / slice / OCI image / disk image) -- that is a deployable composition, a distinct concept with its own pipeline.
- Upstream package recipes -- those live in a polyrepo per `source-layout.md`; build-asset components are monorepo.

## Component shape: `<consumer>-assets/`

Asset-producing components are **non-Cargo** siblings to toolchain crates inside this monorepo. They participate in the workspace's `STATUS.toml` protocol and follow the same conventions, but are not Cargo workspace members.

Naming: `<consumer>-assets/`, where `<consumer>` is the toolchain component that primarily consumes the asset. First instance: `test-vm-assets/`. Second instance: `bootstrap-assets/` -- produces the stage0 set of Ur Project-format packages by converting upstream RPMs, so that `pkg-build` has a buildroot before Ur Project-native packages exist; see [`buildroot.md`](buildroot.md). Anticipated future instances: `pkg-sandbox-assets/`, `compose-disk-assets/`.

Layout:

```
<consumer>-assets/
  STATUS.toml            per docs/design/status.md
  README.md              what's here, how to build, who consumes
  hashes.toml            pinned sha256 + size for every artifact
  recipes/               one file or dir per artifact
  scripts/
    build.sh             entry point: ./scripts/build.sh <name>
    verify.sh            check hashes against hashes.toml
  keys/ or fixtures/     auxiliary deterministic inputs (test-only keys, seeds)
  out/                   gitignored; build outputs land here
  .gitignore             ignores out/, build caches, editor noise
```

The recipes and `hashes.toml` are committed; the `out/` tree is not.

## `hashes.toml` schema

```toml
# Pinned sha256 + size + recipe pointer for every artifact this
# component produces. Updated only when a recipe deliberately
# changes; otherwise the build must reproduce the pinned hash.

[<artifact-name>]
sha256       = "<64-hex lowercase>"
size_bytes   = <integer>
recipe       = "recipes/<file-or-dir>"
generated_by = "scripts/build.sh"
```

Consumers reference an artifact by name; the file maps name -> hash + recipe.

The same canonical-bytes / determinism rule that pkg-format applies to manifests applies here: `hashes.toml` is committed; tools regenerate the artifact and verify the hash matches.

## Lifecycle

| Phase | What happens |
|---|---|
| **Recipe** | Author writes the recipe (mkosi, Dockerfile, shell, etc.) and any auxiliary deterministic inputs. Committed. |
| **Generate** | `./scripts/build.sh <name>` runs the recipe; output lands in `out/<name>.<ext>`. |
| **Verify** | `./scripts/verify.sh <name>` hashes the output and compares to `hashes.toml`. |
| **Pin** | First successful, reproducible generation pins the hash into `hashes.toml`. Committed. |
| **CI gate** | Every PR touching `recipes/`, `scripts/`, or any auxiliary input rebuilds N times on different runners and byte-compares. Drift blocks merge. |
| **Distribute** | Default: regenerate locally. Future: artifact store / CDN keyed by hash. |
| **Consume** | Consumer (toolchain crate's CI / integration test) reads `hashes.toml`, fetches or builds, sets the consumer-specific env var, runs. |

## Reproducibility discipline (mirrors `pkg-build`)

Recipes must produce byte-identical output across builders. Common sources of nondeterminism to fight:

- Filesystem timestamps -- pin via `SOURCE_DATE_EPOCH`.
- Package install order -- sorted package lists; never let install order leak into the output.
- Pinned upstream versions -- exact base distro release, exact package versions, exact mirror URLs where applicable.
- Fixed UUIDs / machine-id / random seeds -- hard-code or derive deterministically from inputs.
- Locale -- always `LC_ALL=C.UTF-8` (overrides any `LC_*`/`LANG` the recipe inherits; C collation, UTF-8 charset).
- `tar` normalization where tarballs are involved: `--sort=name`, `--owner=0`, `--group=0`, `--numeric-owner`, `--mtime=@$SOURCE_DATE_EPOCH`.
- Compression layers (zstd, qcow2 internal compression, etc.) -- use deterministic compressors with fixed levels.

The CI gate is the only formal claim of reproducibility. Recipes that pass the N-times-byte-identical check graduate from `implementation` to `mvp`; recipes that don't are still in flight regardless of feature-completeness.

## Consumer-side contract

Consumers refer to assets by hash, not by file path. Concrete patterns:

- **Test-time env var pin.** The consuming integration test reads an env var (e.g., `TEST_VM_BASE_IMAGE`) that points at a built artifact. The test verifies the hash matches the consumer-side pin (which may live in the consumer's own config) and fails loudly if it doesn't.
- **CI fetcher.** A small script in the consumer's CI reads the asset component's `hashes.toml`, looks for the artifact in a local cache keyed by hash, regenerates if absent, and exports the env var.

Tools to share later (out of scope for the first asset component):

- A workspace-level `tools/assets-fetch.sh` (or eventually a Rust crate) that any consumer can call.
- A CDN-backed cache resolving hash -> URL.

## Distribution model: local-regeneration first

Two viable models; the project default is **local regeneration**.

- **Default: regenerate locally.** Anyone with the recipe and a sufficient host can rebuild bit-identical. Recipes are the trust root; cached binaries are convenience.
- **Future: CDN cache.** Hash-keyed cache layered on top. Adds infra but skipped initially.

This mirrors the broader reproducibility philosophy: `pkg-build` is hermetic and reproducible-as-gate because the source recipe is the trust root. Same logic applies one layer up.

## Integration with existing workspace docs

- **`source-layout.md`** -- asset components are monorepo siblings to toolchain crates. Recipes + `hashes.toml` are committed; `out/` is not. No submodules.
- **`status.md`** -- asset components participate in the `STATUS.toml` protocol. `phase` follows the same enum; `api_stable` is conceptually always `false` (no public Rust API).
- **`testing.md`** -- reproducibility-as-CI-gate extends to asset recipes.
- **Workspace `CLAUDE.md`** -- stay-in-your-lane applies. Asset agents stay in their `<consumer>-assets/` directory and surface any consumer-side contract changes via `STATUS.toml [blockers].internal`.

## What asset components are NOT

- Not Cargo crates (no `Cargo.toml`; not workspace members).
- Not test fixtures (those live in `test-corpus/`).
- Not composition outputs (those are deployable systems produced by `compose-*`).
- Not upstream package recipes (those are polyrepo per `source-layout.md`).
