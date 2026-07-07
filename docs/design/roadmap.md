# Bootstrap roadmap

Single full-time person. Aggressive but realistic. Inclusive of the testing investment described in [`testing.md`](testing.md).

## Phase 0 -- Format & primitives (weeks 1-6)

Goal: a Rust crate that reads, writes, and verifies the wire format. Nothing else.

- TOML manifest schema (locked enough for canonical-bytes signing).
- `.pkg-meta` / `.pkg-data` parser-writer.
- Ed25519 sign/verify via `ed25519-dalek`.
- TUF metadata (threshold = 1).
- Per-file hash verification harness.
- Conformance test vectors.

Deliverable: `cargo test` passes against >=30 fixtures covering happy path + malformed input + sig mismatch + hash mismatch.

## Phase 1 -- Resolver, install, GC (weeks 6-14)

Goal: install hand-written packages onto a Fedora host. No builds yet; manifests hand-rolled.

- resolvo with Requires/Provides/Conflicts model.
- Plain transactional file state store (`/var/lib/pkg/installed/<name>/...`).
- `pkg install`, `pkg remove`, `pkg query`.
- GC: DT_NEEDED scan across installed binaries + `/proc/*/maps` scan.
- FHS-install backend only.
- ~10 hand-rolled test packages.

Deliverable: install/remove/upgrade on a Fedora VM; `pkg remove` blocks correctly when running processes hold libraries.

## Phase 2 -- Hermetic builder (weeks 14-22)

Goal: build packages from source, hermetically, reproducibly. Still hand-written build configs.

- Sandbox: userns + landlock + seccomp via `rust-landlock`, `nix`, `seccompiler`.
- Build phase runner (configure / build / check / install).
- Lua-5.4 embedded, hand-bound C API.
- Reproducibility verification harness: rebuild N times, byte-compare.
- Hand-write build configs for ~20 packages across autotools / cmake / meson / cargo.

Deliverable: builder produces byte-identical artifacts across rebuilds.

## Phase 3 -- Autobuilder MVP (weeks 22-34)

Goal: per-upstream git trees, autodiscovery, no hand-written build configs for common cases.

- Per-upstream layout finalized: a single `recipe.toml` plus `patches/` blobs.
- Build-system probes: autotools / cmake / meson / cargo (~70% of common upstreams).
- Functional-split via path-glob classify rules.
- License discovery via askalono.
- Test against 50+ real upstream projects; iterate classify rules.

Deliverable: bumping a package version becomes "edit `recipe.toml`'s top sections, run autobuilder, review diff, sign."

## Phase 4 -- Composition backends (weeks 34-40)

Goal: same package set composes into all four targets.

- erofs slice composer; stackable activation via overlayfs.
- OCI image composer (per-slice or merged layer).
- Disk image composer (GPT + ESP + signed erofs `/usr` + writable `/etc`+`/var`).
- Triggers: prebake offline modes, online runner for FHS install.

Deliverable: bootable USB from the catalog; OCI image of a server payload from the same catalog.

## Phase 5 -- Self-hosting bootstrap (weeks 40-43)

Goal: minimum viable OS that boots, runs the package manager, rebuilds itself.

- Bootstrap on Fedora host: glibc -> binutils -> gcc -> coreutils -> bash -> util-linux -> kernel -> systemd -> ...
- ~120 packages for a usable minimal system (the bootstrap subset closed at 119).
- Milestone 1: disk image boots to shell.
- Milestone 2: rebuild every catalog package from inside that running system.
- Milestone 3: rebuild the package manager itself from inside that system.

Deliverable: a `.pkgtar` of a self-hosting minimal system. Chicken-and-egg loop closed.

The stage progression (stage0 from `bootstrap-assets`, stage1 native against stage0, stage2 native against stage1, fixed-point check stage1 = stage2) and the orchestration that drives a rebuild round are specified in [`bootstrap-rebuild.md`](bootstrap-rebuild.md).

**Phase 5 is ~2-3 weeks if Phase 3's autobuilder is solid.** With a working autobuilder, bootstrap is mostly mechanical. Days inside the window are eaten by gcc multi-pass bootstrap, glibc weirdness, kernel + initramfs integration, and trigger ruleset's first run against a live system.

## Phase 6 -- Repo & ops infrastructure (months 11-16)

Goal: maintainer lands a bump -> signed bytes on CDN within minutes.

- Static-files repo on S3-shaped backend + CDN.
- Upstream watcher service.
- PR autobuilder runner.
- **Manifest-diff UI** (frontend; biggest UX investment of the project).
- Signing build farm, separate from PR validation.
- Submission / removal workflows.
- SBOM emission (SPDX / CycloneDX) projected from the attestation DAG; see [`sbom.md`](sbom.md).

Deliverable: end-to-end -- upstream releases -> bot PR -> CI autobuilder -> maintainer reviews diff -> merge -> CDN within 30 minutes.

## Phase 7 -- Catalog growth (years 2-5)

- Probes for go, setuptools, pep517, npm, yarn, maven, gradle.
- Submission UI hardening for community contribs.
- Documentation, contributor onboarding, RFC process.
- Reproducibility maintenance (never-done backlog).

This is when the project either grows or burns out.

## Phase 8 -- Governance transition (year 3+)

- BDFL -> maintainer-team handoff.
- Multi-key TUF migration (threshold 1 -> N).
- Foundation if commercial interest materializes.
- Security response team.

The riskiest phase. Most ambitious projects don't survive it.

## Realistic milestones

- **boots-to-shell**: ~ month 10-11 of focused work
- **self-hosting**: ~ month 11-12
- **useful for small audience**: ~ year 2
- **production-ready**: ~ year 3-4

Aggressive but not insane for one focused person.
