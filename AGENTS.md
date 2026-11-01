# AGENTS.md -- The Ur Project

Instructions for coding agents working in this repository, whatever the
harness. A directory's own `AGENTS.md` adds to this one and wins where
they disagree; read the nearest one before editing anything under it.

## The project

A Linux distribution built from first principles, all of its tooling in
Rust. A build layer turns upstream tarballs into signed, RPM-shaped,
FHS-respecting packages; a composition layer turns those into FHS
installs, immutable slices, OCI images and bootable disk images. The
autobuilder does the building; humans write nudges, not specs. One
maintainer (BDFL), early design phase.

No Python in the code that builds the distribution, and no Python
scripts in recipes unless the package itself is Python packaging.

## Read before changing

The docs are authoritative and the code follows them. A deliberate
divergence changes the doc first.

- `docs/ARCHITECTURE.md` -- the overview
- `docs/design/` -- design docs; `distribution-principles.md` is the
  constitution every recipe and tool answers to
- `docs/components/<crate>.md` -- each crate's contract and interface
- `docs/dependency-graph.md`, `docs/glossary.md`
- `docs/design/testing.md` -- what each class of component must test

Runbooks written for agents:

- `docs/recipe-workflow-howto.md` -- crafting recipes through designer
- `docs/rust-packaging-howto.md` -- Rust crates and closures
- `docs/review-workflow-howto.md` -- read-only per-crate review

## Build and test

```
cargo build --workspace
cargo test  --workspace
cargo llvm-cov --workspace
cargo mutants --workspace
```

Prefer `-p <crate>` while iterating; run the crate's whole test suite
before committing.

## Conventions

- **ASCII only**, in code, comments, docs, commit messages, errors and
  output. `--` not a dash, `->` not an arrow, `>=` not a symbol,
  straight quotes, `[x]` not a check mark.
- **Commits carry no tool attribution**: no `Co-Authored-By:`, no
  "Generated with", no session links, whatever your harness adds by
  default. Author identity for any metadata in this codebase is
  `Auke Kok <sofar@foo-projects.org>`.
- **Never `git push`.** Stop after `git commit`; the maintainer pushes.
- **Commit as you go**, one logical step per commit, staging explicit
  paths. Never `git add -A`, `git add .` or `git add --all`: the tree
  holds other agents' work in progress and untracked local files.
- **Comments only for a non-obvious why.** No multi-paragraph
  docstrings restating what the code says.
- **Tests:** effective full coverage (>= 90% measured), plus fuzz,
  proptest or real-kernel integration as `docs/design/testing.md`
  requires for the component's class. A fix comes with the test that
  would have caught it.
- **Reproducible builds** are a gate, not an aspiration.

## Anti-patterns

- Code drifting from `docs/design/`.
- Cross-crate logic that is "almost the same": factor it into a shared
  crate; `docs/components/<name>.md` is the contract.
- New dependencies without supply-chain thought. Every crate added is
  signature surface; prefer pinned, well-audited ones.
- Composition backends as separate pipelines. They share
  `compose-core`; backend differences live in materializer methods.
- A server binary calling a model. The MCP servers and APIs never do
  inference; the agent on the other end of MCP supplies it.

## Parallel agents: stay in your lane

Other agents are likely working on other components at the same time.

- **Edit only the component you were assigned.** Read anything; write
  only under your component's directory.
- **No drive-by fixes.** A bug elsewhere goes in your report or your
  `STATUS.toml`, not into that component.
- **Shared files need the maintainer's approval:** the workspace
  `Cargo.toml`, everything under `docs/`, `.gitignore`, `LICENSE`, and
  this file.
- **Adding a crate to the workspace** is the one carve-out. Scaffold
  the crate fully and verify it builds on its own first
  (`cargo build --manifest-path <crate>/Cargo.toml`), then make one
  commit that only adds it to `members` in the workspace `Cargo.toml`.
- **Blocked on another component?** Record it in your `STATUS.toml`
  under `[blockers].internal`, naming the component. Do not change the
  other component to unblock yourself.
- **Before depending on another component's API**, read its
  `STATUS.toml`: `phase` and `api_stable`. `api_stable = false` means
  expect it to move.

Cross-component work happens only when the maintainer has asked for it.
If a task seems to need it, stop and ask.

## STATUS.toml

Each component has a gitignored `STATUS.toml` (phase, API stability,
progress, blockers). Update it as work moves, never commit it, and
always write it atomically: write `STATUS.toml.tmp`, then rename it
onto `STATUS.toml`. Never edit it in place. Schema and protocol:
`docs/design/status.md`.

## The live build system is not in this tree

A checkout is source only. The running dispatcher, designer and their
state live under `/var/lib/dispatcher`, which you cannot read and must
not try to: no `sudo`, ever, and nothing under `/var/lib/dispatcher`,
`/var/log/dispatcher` or `/etc/dispatcher`. Anything left in the tree
that looks like recipes or repo data is a remnant, not the live set.

To work with the running system -- recipes, closures, builds, license,
CVE and malware review -- go through its MCP servers and the read-only
web UI at `http://localhost:8081`. The kit for that, with the role
rules (you submit, the maintainer decides; never approve anything) and
provisioning steps, is `designer/contrib/agents/AGENTS.md`, installed on
build hosts as `/usr/share/dispatcher/agents/AGENTS.md`.

Deploying is the maintainer's job: do not install, restart or enable
system services.

A tool missing from the host (a compiler, `gpg`, a scanner) is not
something to work around or fetch: name it and ask the operator to
install it.
