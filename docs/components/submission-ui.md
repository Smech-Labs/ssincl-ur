# submission-ui

**Layer:** Ops infrastructure
**Sizing:** M
**Status:** Implementing.

> This is not a separate crate. "submission-ui" is the recipe authoring and
> editing surface built **into `dispatch-web`** (front end) and **`designer-api`**
> (back end). The earlier draft specced a standalone URL-first frontend; that
> scope is now absorbed here. See [`dispatch-web.md`](dispatch-web.md).

## Purpose

Author and edit recipes from the browser, all the way to a reviewable build,
without dropping to MCP/CLI:

- **Edit an existing recipe.** From a recipe detail page, `edit` opens the
  recipe in a CodeMirror editor with live lint. Saving clones it into an
  editable candidate (release bumped); building runs it and lands a proposal.
- **Create a new recipe from an upstream URL.** A form fetches + verifies an
  upstream tarball, scaffolds a stub recipe, and opens it in the same editor.
  New recipes are **URL-first only** -- every submission runs through a build
  before review (no bare hand-authored recipe with no upstream tarball).
- **Build + preview + promote.** Building resumes the candidate's closure; the
  resulting proposal carries the manifest/recipe diff in the existing designer
  target view. Promotion into the canonical tree stays the existing
  human-gated proposal decision.

## Position in architecture

- **Depends on:** `designer-api` (recipe language-server + authoring endpoints),
  `dispatch-web` (SPA host, reverse proxy, token box), CodeMirror 6 (the one
  bundled frontend dependency).
- **Depended on by:** operators authoring/curating recipes.

## Editor substrate

The editor is built on **CodeMirror 6**, bundled by a contained esbuild build
under `dispatch-web/editor/` into `static/editor.js` (an IIFE exposing
`window.RecipeEditor.mount`). It is lazy-loaded only on the editor routes so it
stays off the main page weight; the committed `editor.js` keeps a plain
`cargo build` toolchain-free (`make editor` regenerates it). This substrate is
deliberately chosen so the editor can grow IDE-grade features (completions,
hover, quickfixes) without a rewrite -- see the roadmap below.

## Back end: a recipe language server over HTTP

New `/designer/v1/*` endpoints served by `designer/src/http.rs`, reached from
the browser through dispatch-web's existing designer proxy (the operator's
pasted Curator PASETO rides as the bearer; Viewer-gated reads work tokenlessly
through the proxy's injected viewer token). All authoring writes reuse the
existing designer machinery; **designer stays the single writer** of its
candidate tree.

Analysis (Viewer):
- `POST /recipes/lint` -- format gate + every semantic/cross-file check against
  the posted recipe text and optional sibling files. Returns
  `{diagnostics: [{severity, code, message, range}]}`. `range` is reserved for
  per-span diagnostics (null today; the wire shape carries it so per-span
  diagnostics slot in without a client change).
- `POST /recipes/format` -- canonical F1-F7 form (`recipe_fmt::format_recipe`).

Authoring (Curator):
- `POST /recipes/redo` -- clone a canonical recipe into a fresh editable
  candidate (release bumped) filed against a paused `web-edit-<name>` closure.
- `POST /recipes/seed-from-url` -- fetch + verify an upstream tarball, scaffold
  a stub, and file it as a candidate in a paused `web-new-<name>` closure.
- `GET  /candidates/{closure}/{name}/files` -- the editable file set + target id.
- `POST /candidates/{closure}/{name}/save` -- persist editor changes onto the
  candidate dir in place (path-escape guarded), then re-lint.

Build / preview / promote reuse existing endpoints: closure resume -> build ->
proposal -> `GET /proposals/{id}/diff` (manifest preview) ->
`POST /proposals/{id}/decide` approve (human-gated promote).

## Front end

Vanilla-TS SPA views in `dispatch-web/static/bundle.js`, sharing one
`wireRecipeEditor` helper (format / save / build wiring):

- `#/registries/{reg}/recipes/{name}/edit` -- edit a canonical recipe
  (redo on first save).
- `#/candidates/{closure}/{name}/edit` -- edit an existing candidate
  (save writes straight to it).
- `#/recipes/new` -- the from-URL submission form.

## Key invariants

- Every submission runs through the autobuilder before review (the build &
  preview step); promotion to the canonical tree is the existing human gate.
- New recipes are URL-first: the scaffolder refuses an empty `license_hint` and
  there is no bare-no-upstream authoring path.
- Designer is the single writer of `data/designer/candidates/`; the browser
  never writes recipe files directly.
- Duplicate submissions dedup on N-V-R via `submit_candidate_into_closure`.

## Test requirements

- **Unit (designer):** lint/format/redo/save/seed-from-url handler behavior,
  auth gating, path-escape guard, round-trip through a candidate (in
  `http.rs` tests).
- **Live:** the from-URL fetch and the browser-to-designer-api round trip
  (lint squiggles, format, save, build) need the running services.

## Roadmap (IDE-grade)

- `POST /recipes/complete` -- completions: package names from the registry for
  `[build_deps]`, SPDX ids for `license_hint`, stage names.
- Hover, recipe_fmt-backed quickfixes, patch-blob management UI, in-tree source
  editing.

## Acceptance criteria for MVP

- [x] Edit an existing recipe in-browser -> candidate -> build -> proposal.
- [x] Create a new recipe from a URL -> editable candidate.
- [x] Live lint + canonical format in the editor.
- [ ] Completions / hover (IDE roadmap).
- [ ] End-to-end verified on a live instance.
