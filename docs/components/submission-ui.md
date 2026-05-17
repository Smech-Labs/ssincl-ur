# submission-ui

**Layer:** Ops infrastructure
**Sizing:** M (~4 weeks; frontend)
**Status:** Not started

## Purpose

Frontend for new-package proposals. Workflow:

1. Contributor submits an upstream URL + brief justification.
2. Backend invokes the autobuilder against the URL.
3. Output presented for review (using the same `manifest-diff-ui` shape, but starting from "no prior package").
4. Maintainer accepts -> new per-upstream git tree created with the contributor's submission as the initial commit.

## Position in architecture

- **Depends on:** autobuilder-core (via API), manifest-diff-ui (shared rendering components), git forge API.
- **Depended on by:** contributors proposing new packages.

## Stack

Frontend (TypeScript + framework). Shares components with `manifest-diff-ui`.

## Required features

- Submission form: URL, optional justification, optional `recipe.toml` / `overrides.toml` content.
- Autobuilder invocation status: queued / running / done / failed.
- Resulting manifest preview (using manifest-diff-ui's components in "new package" mode).
- Maintainer accept / reject flow (for accept: creates a new git tree from the submission).

## Key invariants

- Every submission runs through the autobuilder before maintainer review (prevents proposals where the package would not actually build).
- Duplicate submissions (same upstream URL) are detected and merged into one tracking thread.

## Test requirements

- **Unit:** submission form validation, autobuilder invocation API.
- **Integration:** submit -> autobuilder runs -> preview rendered -> accept -> new git tree created.

## Acceptance criteria for MVP

- [ ] End-to-end submission flow works on a test instance.
- [ ] Duplicate detection.
- [ ] Maintainer accept creates a working per-upstream git tree.
