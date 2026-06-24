# manifest-diff-ui

**Layer:** Ops infrastructure
**Sizing:** L (~10 weeks; **frontend skill required**)
**Status:** RETIRED (2026-06-24) -- superseded by `dispatch-web`.

> **This component will not be built.** The maintainer review-diff it
> specced was realized inside `dispatch-web` instead, against a different
> architecture than this doc assumed. `dispatch-web`'s proposal/source-diff
> surface (driven by designer `proposal_diff`) already delivers the core:
> per recipe-component file diff, per-subpackage `pkg-meta` + semantic
> contents diff, `new`-vs-`update` classification, and the upstream
> source-bump diffstat. Review happens **live against the designer journal**
> with a **human-gated promote** (`designer review -> approve`), not by
> loading git-forge PR artifacts and clicking "merge" as this spec assumed.
>
> Two surfaces from the table below are **not yet first-class** in
> `dispatch-web` and are tracked there as enhancements (see
> [`dispatch-web.md`](dispatch-web.md) "Planned enhancements absorbed from
> manifest-diff-ui"):
> - a **dedicated soname / ABI-break panel** (today sonames appear only
>   inside the raw `pkg-meta` TOML diff; ABI-break *detection* is already
>   enforced by the designer soname-abi promotion gate + the
>   autobuilder-rebuild ABI cascade, just not rendered as a UI warning);
> - a **license-delta panel** (today `dispatch-web` shows `license_scans`
>   rows, not a baseline-vs-new SPDX delta).
>
> The original spec is retained below for history.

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
