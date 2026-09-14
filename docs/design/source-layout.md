# Source code layout

Two repo shapes, deliberately chosen for different scope:

| Scope | Shape | Where |
|---|---|---|
| Toolchain (format, install, build, autobuilder, composition, triggers, ops, test infra) | **monorepo** | this repo (`ur-project`) |
| First-party applications that run on a target machine | **one repo each** | `boot-manager`, `instance-setup`, `ca-trust`, `flagger`, `live-init`, `live-install` |
| Upstream package recipes (one per software project being packaged) | **polyrepo** -- one git repo per upstream | `ur-pkg-glibc`, `ur-pkg-gcc`, `ur-pkg-systemd`, ... (thousands at full scale) |

No git submodules anywhere. The two scopes are linked by convention and tooling, not by submodule machinery.

## Toolchain: monorepo

The toolchain lives in this repository -- one git tree, one Cargo workspace, all ~48 component crates as siblings. See [`../dependency-graph.md`](../dependency-graph.md) for the component layout.

### Why monorepo for the toolchain

- **Tight coupling.** `pkg-format`'s types ripple through nearly every other crate. Refactoring the manifest schema requires updating consumers atomically; that's one PR in a monorepo, an N-PR coordination dance with submodules.
- **Cargo workspace.** `cargo build --workspace`, `cargo test --workspace`, shared `[workspace.dependencies]` for pinned versions. None of this works cleanly across submodule boundaries.
- **Single history.** One git log, one set of refs, one CI pipeline. Easier to navigate, bisect, and reason about.
- **Solo / small-team stage.** Repository overhead per component is real; submodules amortize only when many independent maintainers actually exist. They don't yet.
- **Precedent.** rust-lang/rust, tokio-rs/tokio, bytecodealliance/wasmtime, helix-editor/helix. The Rust ecosystem heavily favors workspace-monorepo for related crates, for these reasons.

### What's in the toolchain monorepo

Everything that ships *as* the Ur Project's tooling and core infrastructure:

- The format / install / build / autobuilder / composition / triggers crates.
- The CLI binary (`pkg-cli`).
- Shared test infrastructure (`test-fuzz`, `test-corpus`, `test-repro`, `test-mutation`, `test-coverage`).
- Operational services (`upstream-watcher`, `signing-farm-controller`, `repo-server`, `dispatcher`, `removal-workflow`).
- Frontends (`manifest-diff-ui`, `submission-ui`) -- TypeScript projects, not Cargo crates, but co-located here for atomic deploys with the backends they consume.
- **Build-asset components** (e.g., `bootstrap-assets/`) -- non-Cargo siblings to toolchain crates that produce bulky binary artifacts (stage0 packages, sysroots, golden reference images) via deterministic recipes. Recipes and pinned `hashes.toml` are committed; the binary outputs are not. See [`build-assets.md`](build-assets.md) for the generic lifecycle.
- Documentation (`docs/`) -- design, components, dependency graph, governance, this file.

What's NOT here: any individual upstream package's recipe, or the functional testing of composed images -- that is `ur-test`, a separate repo run on test hosts.

### Workspace lockfile: commit it with the dependency change

`Cargo.lock` is a single workspace-root file shared by all ~48 crates. Any commit that edits a crate's `[dependencies]` regenerates it on the next `cargo build`. **Stage `Cargo.lock` in that same commit** -- the one that changed the `Cargo.toml`.

This is not a lane violation. The lockfile delta is the direct, mechanical consequence of an in-lane `Cargo.toml` edit, so its author owns it; bundling the two is correct, not a drive-by edit of a shared file. The failure mode is the opposite: a path-scoped component commit (`git add <crate>/`) that omits the root `Cargo.lock` leaves the regeneration uncommitted, and every later `cargo build` reproduces the same dirty diff until someone notices. A standalone `Cargo.lock: sync ...` catch-up commit is the fallback when several dep changes have already landed lockfile-less, not the intended path.

The same principle covers any shared-root file a scoped change touches as a side effect: if component work adds a `docs/glossary.md` term (or any other root doc line), that line ships in the component's commit, not orphaned in the worktree.

## First-party applications: one repo each

Software this project writes that runs on an *installed or live machine*
rather than on the build floor gets its own repository. Not the monorepo, and
not `ur-pkg-*` either: these are upstreams that happen to be ours, so the
recipe that packages one is an ordinary recipe repo pointing at an ordinary
release tarball.

The test is **which machine the code runs on**, not whether it is packaged --
`ur-project` is packaged too. `pkg` runs on a target machine and stays here
because it is the client half of the toolchain and is coupled to `pkg-format`
and friends; an installer or a boot manager is coupled to nothing here.

In practice the two criteria agree, and when in doubt the second decides:

- **Does it depend on a workspace crate by path?** If yes, it is toolchain.
  The monorepo exists for that coupling. If it talks to `pkg` by running it,
  or is read as a file out of a staged closure, that is not coupling.
- **Does it want its own release cadence?** These version and tag
  independently (`instance-setup` 0.4.1, `boot-manager` 0.0.6) because a
  composition names them by name and a recipe fetches
  `<forge>/archive/<tag>.tar.gz`. A crate in this workspace versions off the
  producer stack's `git describe` and ships inside
  `ur-project-<version>.tar.gz`, which is wrong for something an image
  installs on its own schedule.

Shape, as the existing ones have it: flat package at the repo root, `Makefile`
with an `install` / `install-aux` split so the packaging sandbox can stage
everything that is not the compiled binary without cargo, `COPYING`,
`README.md`, `SECURITY.md` where the trust model needs one, and a
`STATUS.toml` using `[progress].summary` plus `[notes].done`/`next` rather
than this repo's `progress_pct` and free-form `notes`.

Design docs for them live here only when the design is the distribution's
rather than the program's. `bootable-images.md` is one: it specifies what a
`type = "disk"` composition has to get right, which is this tree's business
however the image is written. The installer's own design was not, and moved
to `live-install`'s `docs/DESIGN.md` on 2026-09-13 -- eligibility rules, a
wizard's screens and a profile list belong to the program, and keeping them
here only split them from the code that implements them. What stayed behind
is what this tree implements: the device target and the empty-disk refusal
in `compose-disk`, and `pkg compose --target`.

Either way they get no `docs/components/` entry, because that directory is
per-component task specs for this workspace.

## Upstream package recipes: polyrepo (no submodules)

Each upstream software project being packaged for the Ur Project gets its own git repo. Naming convention: `ur-pkg-<name>` (e.g., `ur-pkg-glibc`, `ur-pkg-systemd`, `ur-pkg-cargo`). Per [`autobuilder.md`](autobuilder.md), each contains:

```
ur-pkg-<name>/
+-- recipe.toml          # the entire recipe: identity + [[source]] +
|                        #   [[patch]] + build_deps + stage + overrides
+-- patches/
|   +-- 0001-*.patch     # patch blobs referenced by [[patch]]
|   +-- ...
+-- overrides.lua        # optional Lua escape hatch
+-- upstream-key.asc     # optional OpenPGP pubkey for source sig verify
+-- STATUS.toml          # phase, last-built version, blockers (same protocol as toolchain)
+-- README.md            # human-readable notes about this package
```

### Why polyrepo for upstream recipes

- **Independent cadence.** Each upstream releases on its own schedule. Glibc has its rhythm; some niche library hasn't released in five years. Coupling thousands of unrelated cadences into one repo would be operational noise.
- **Independent maintainership.** Different people will eventually own different package recipes. Per-repo permissions are the natural mechanism.
- **Bot-driven updates.** The `upstream-watcher` submits a per-package bump candidate through the designer when upstream releases. One bump, one candidate, one review -- isolated per package. Trivial to manage at scale.
- **Per-upstream history is a useful changelog.** "When did we bump glibc to 2.40 and why?" answered by reading that one repo's git log. Not buried in a monorepo with thousands of unrelated commits per day.
- **Scaling clones.** A maintainer working on one package clones one small repo, not the universe.

### Why NOT submodules linking recipes into the monorepo

- Submodules pin a SHA. Bumping any one upstream means a commit in the monorepo per upstream bump. Thousands of upstreams times bumps per week equals constant monorepo churn for zero informational gain.
- Submodules are notoriously painful in practice (detached HEAD states, recursive clones, "did I update the submodule?" confusion, broken bisect).
- The autobuilder doesn't need recipe repos to be physically inside the monorepo. It clones the recipe repo on demand during a build.
- The bot infrastructure works fine without submodules. The `upstream-watcher` holds the registry of which recipe repos exist; that list lives in toolchain config and is the only "linkage" needed.

## How the two scopes connect

Loosely, by convention:

- The toolchain monorepo defines the recipe schema (see [`recipes.md`](recipes.md) for the `recipe.toml` format; [`autobuilder.md`](autobuilder.md) for what its fields mean to the pipeline).
- Recipe repos follow that schema. The autobuilder validates conformance when it builds them; nonconformance fails CI on the recipe repo.
- The `upstream-watcher` service holds the registry of recipe repos and what to poll for each.
- Recipe repos do not depend on the toolchain as a submodule. They consume the toolchain via the published autobuilder binary or a pinned version reference.

## What's deliberately not in this design

- **Submodules.** Anywhere. The simplification is real: humans and tools never have to reason about submodule state.
- **A `ur-monorepo-of-recipes` aggregator repo.** Tempting at small scale; at thousands of recipes it's unmanageable. The polyrepo registry pattern (a list of recipe repo URLs) scales better.
- **Mirroring recipe repos into the toolchain.** Not done. Recipe repos are independently cloneable and don't need to be co-located.
- **Per-component repos for the toolchain.** The toolchain crates stay as one repo for the reasons above. If a single component genuinely outgrows the workspace and needs independent release cadence (e.g., `pkg-lua` becomes a general-purpose Rust-Lua crate with its own users outside the Ur Project), it can be spun out then. That's a future migration, not a startup choice.

## Future evolution

If the toolchain monorepo grows uncomfortably large (>10k commits, >100 crates, slow CI), candidates for spinning out:

- The frontends (`manifest-diff-ui`, `submission-ui`) -- different release cadence and skill set; natural seam.
- `pkg-lua` -- if it gains adoption outside the Ur Project as a sandboxed-Lua-in-Rust binding.
- `pkg-tuf` -- if it stabilizes and external projects want to depend on it.

These are migrations to consider when there's real friction. Not preemptively.
