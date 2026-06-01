# manifest-diff-ui

**Layer:** Ops infrastructure
**Sizing:** L (~10 weeks; **frontend skill required**)
**Status:** Not started

## Purpose

The maintainer's review surface. Shows a manifest diff between the current published version of a package and the proposed new version (output by the `dispatch` daemon). This is the single most important UX surface in the entire project.

## Position in architecture

- **Depends on:** pkg-format (manifest schema understanding); the autobuilder runner's PR artifacts.
- **Depended on by:** maintainers, during every package bump review.

## Stack

**Frontend, not Rust.** Likely TypeScript + Svelte / React / Vue. Backend (if any) is a thin static-site generator or a Rust API server emitting JSON.

This is the natural place to involve a frontend contributor -- minimal Rust touch, well-defined input format.

## Required diff features

| Surface | Content |
|---|---|
| **File list** | Added / removed / modified files, with size delta. |
| **Sonames** | Added / removed / changed sonames in `[deps.provides.soname]`. **Most load-bearing case** -- soname removal breaks consumers. |
| **License delta** | Per-file SPDX changes; aggregate change. |
| **Dep changes** | Requires / Conflicts deltas. |
| **Classify outputs** | Per-subpkg file count change; flag if rules behaved unexpectedly. |
| **Reproducibility** | Hash of build environment; should match unless build inputs explicitly changed. |
| **ABI break warning** | Highlighted when sonames removed or major version'd. |

## Key invariants

- Read-only: never modifies repo state. Decisions are made by clicking "merge" in the underlying git forge.
- Loads from PR artifacts (JSON-formatted manifest diff); does not need to talk to the autobuilder.
- Performant on large diffs (texlive-full has 100k+ files; UI must remain responsive).

## Test requirements

- **Unit:** diff rendering for various edge cases.
- **Visual regression:** key UI states snapshot-tested.
- **Performance:** large diffs (10k+ files) render in under 2 seconds.

## Acceptance criteria for MVP

- [ ] Renders meaningful diffs for >=10 representative real-world package bumps.
- [ ] ABI-break warnings catch every soname-removal case in test fixtures.
- [ ] Performant on 10k-file diffs.
- [ ] Tested across Firefox / Chromium.
