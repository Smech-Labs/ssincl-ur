# license-mcp

> **Crate name:** `license-mcp`. **Binary:** `license-mcp` (an MCP
> server). The crate name and binary name are the same; there is
> no library half exposed under a different name.

**Layer:** Recipe-authoring infrastructure (Tier 5, alongside
`designer`).
**Sizing:** M (~5-6 weeks for the scan engine + curation surface;
pattern corpus grows continuously after that).
**Status:** Design (this document is the spec; crate scaffold
landing alongside).

## Purpose

A standalone MCP server that takes file bytes and returns a
per-file SPDX verdict. Combines deterministic detection tiers
with an MCP-driven curation loop:

1. `SPDX-License-Identifier:` tag in the file: trust verbatim. A
   package manifest's declared license (Cargo.toml
   `package.license`, package.json `license`, pyproject.toml
   `project.license` as a string) is the same kind of statement
   and is trusted the same way. Then short-form notices, read
   exactly: a table of verbatim steward-published notices (MPL Exhibit A/B, the MPL-1.1
   tri-license, the Apache appendix, LLVM's header, the Rust
   `Apache-2.0 OR MIT` dual, ...) and a GNU grammar that parses
   family + version + later-clause out of GNU grant phrasing.
2. `askalono` against the builtin SPDX template store: high-
   confidence whole-license-text match.
3. `askalono` against a license-mcp-curated store of header
   snippets (the corpus this component owns and grows).
4. Residue: surface to the connected agent via a `resolve_unknown`
   tool. The agent picks an SPDX expression; the server stores
   the (snippet, SPDX, confidence) tuple as a new candidate
   pattern. Over time the corpus matures and the agent gets
   called less.

The model maps onto the clear-linux `clr-license` shape (2018):
HTTP-submitted candidate files, LLM-classified headers, curated
corpus, false-positive feedback loop. License-mcp is the Ur Project
rebuild of that pattern, expressed as an MCP server with whatever
agent the operator runs (any MCP client) as the inference partner.

## Position in architecture

```
caller (designer at scaffold time;
        dispatcher at build time;       per-file submissions
        ad-hoc CLI)              ----bytes----> license-mcp -> license-api ---read+write--> journal.sqlite
                                                     |                                ^
                                                     | resolve_unknown                |
                                                     v                                |
                                                 connected agent                      |
                                                 (any MCP client)                     |
                                                     |                                |
                                                     +--decides SPDX, returns---------+
```

License-mcp is intentionally separate from `designer` and
`autobuilder-license`. The boundaries:

- **`autobuilder-license`** (askalono, deterministic, already MVP)
  is the *library* used by license-mcp at tiers 2 and 3. Its
  per-file detection over whole LICENSE files stays as the
  build-time deterministic gate inside `autobuilder-core`. It
  does not know about license-mcp.
- **`license-mcp`** is the *MCP server* that wraps askalono with
  a custom corpus store, adds SPDX-tag short-circuit, and exposes
  the curation surface to an agent. License-mcp depends on
  autobuilder-license; the reverse is not true.
- **`designer`** is the typical caller at scaffold time. designer
  fetches + unpacks + enumerates files + submits bytes; designer
  reads the per-file report; designer writes the resulting
  `license_hint` into the stub recipe. designer does not link
  license-mcp; it speaks MCP to it.
- **`dispatcher`** may also invoke license-mcp during the build
  pipeline (as a refinement of autobuilder-license's verdict).
  Open question deferred to implementation.

## Authoritative references

- Recipe shape: [`../design/recipes.md`](../design/recipes.md) --
  `license_hint` is a required field; license-mcp produces the
  value that lands there.
- License detector library: [`autobuilder-license.md`](autobuilder-license.md).
- Designer architecture: [`designer.md`](designer.md) -- the
  reference shape for an MCP server with a curation surface and
  a journal-backed corpus.
- Upstream prior art (informational): the clearlinux `autospec`
  source under `~/clr/projects/autospec/autospec/`, especially
  `license.py`, `license_hashes`, `license_blacklist`,
  `license_translations`.

## Core invariants

These are policy, not deductions:

- **Scan every file, no exceptions.** The walker does not have a
  skip-list. Even autotools-generated files, vendored third-party
  trees, test fixtures, and generated parser output get scanned
  and reported per-file. Whether a file enters the *aggregate*
  SPDX expression is a separate aggregation-policy decision (see
  below). The point of exhaustive scanning is no blind spots --
  the surprises hide in the corners.
- **Trust declared SPDX tags verbatim.** When a file carries a
  `SPDX-License-Identifier: <expr>` tag, the value is the answer.
  No askalono. No agent. No "verify against the LICENSE file."
  Not the Ur Project's job to audit upstream's stated licenses.
- **Send-style ingestion.** The caller submits file bytes in MCP
  tool args. license-mcp never opens files from caller-supplied
  paths; the process can be landlocked to its own data dir.
  Hostile-tarball risk lives entirely on the caller side, which
  must read into ephemeral memory (tmpfs / streamed unpack) and
  discard after submission.
- **Deterministic per-run output.** A given (corpus state, input
  bytes) tuple produces a byte-identical `LicenseReport`. Matches
  the determinism invariant `autobuilder-license` already carries.
  The corpus changes over time, but a fixed-corpus replay is
  byte-stable.
- **Pattern lifecycle gated by humans.** Agent-proposed patterns
  enter the corpus as `candidate`. Promotion to `proposed`
  requires one human confirm via a curation tool; promotion to
  `curated` requires a second confirm after the pattern has fired
  on N >= 5 real scans without retraction. Retired patterns stay
  in the journal for replay determinism.
- **No regex in patterns.** Patterns are canonical text snippets
  stored as askalono-compatible templates. askalono's existing
  fuzzy-match machinery handles whitespace, comment-marker, and
  Unicode-normalization variance. License-mcp does not invent its
  own canonicalization rules.
- **Scan completion is enforced by designer, before the first
  build and again at promotion.** Designer's runner is the caller:
  it fetches + verifies a recipe's sources itself, streams the
  bytes through the scan-session API below, and records the
  verdict (with the returned `scan_id` as the audit pointer)
  against the recipe's source sha-set in its own journal. The
  submitting agent never holds the pen -- the old designer-mcp
  `license_attach` tool is retired. Designer refuses to dispatch a
  first build without a record and refuses to promote a candidate
  whose record is missing or still `needs_review` (see
  [`designer.md`](designer.md), "License scan gate" + promotion
  ceremony). License-mcp itself stays a consultant; it neither
  knows about recipes nor blocks anything.

## Aggregation policy (separate layer)

The scan produces an exhaustive per-file report. A configurable
aggregator turns that into the SPDX expression that lands in
`license_hint`. Default policy:

- Exclude vendored trees: `vendor/`, `third_party/`, `3rdparty/`,
  `external/`, `deps/`, `node_modules/`, `Godeps/`, `subprojects/`.
- Exclude autotools-generated: `/configure`, `configure.ac`,
  `Makefile.am`, `Makefile.in`, `*.m4` (top-level `aclocal.m4`
  plus the whole `m4/` macro family -- `libtool.m4`,
  `ltoptions.m4`, `gettext.m4`, ...), `config.guess`,
  `config.sub`, `config.h.in`, `/compile`, `depcomp`,
  `install-sh`, `ltmain.sh`, `/missing`, `mkinstalldirs`,
  `ylwrap`, `autom4te.cache/`.
- Exclude generated parsers / translations: `*.pb.{c,h,go,py}`,
  `*.tab.{c,h}`, `*.lex.{c,h}`, `*.po`, `*.gmo`, `*.mo`.
- Exclude common test-fixture locations: `tests/data/`,
  `test/fixtures/`, `testdata/`.

Pattern-match kinds (deliberately tiny, no glob dep):

- `*.ext` -- suffix match on the dot-prefixed extension
  (`*.pb.go` matches anything ending `.pb.go`).
- `/name` -- exact match on the file's final path component
  (`/configure` matches `pkg/configure` and `pkg/sub/configure`
  but not `reconfigure` or `configure.ac`). Used for short
  autotools script names a substring rule would over-skip
  (`compile` would otherwise swallow `compiler.c`; `missing`
  would swallow `lib/missing.h`).
- anything else -- substring match on the whole label, with no
  component boundary: `vendor/` matches any path containing it
  (`convendor/x.c` too), `deps/` matches `hwdeps/gpl.c`, and
  `depcomp` matches `src/depcompat.c`. An empty pattern in
  `extra_skip` matches every label, and an empty `extra_include`
  re-includes every file.

The aggregator combines remaining files with the conservative
`A AND B` rule from `autobuilder-license` (distinct licenses get
AND'd, not silently merged). A term with a top-level `OR` is
parenthesized inside that chain, so a dual-licensed file cannot
rebind the whole expression.

One exception to plain AND-ing: when a package manifest declares an
expression (`MIT OR Apache-2.0`), an expression that came only from
a license document's own text (LICENSE*, COPYING*, NOTICE*, ...)
and names only licenses the declaration offers is absorbed -- those
files are the texts of the declared alternatives, not further
licenses. A source file stating a license on its own (a tag, a
notice) is never absorbed.

The skip-list governs more than the aggregate. The
`AggregateResult` carries `low_confidence_included` -- the count
of fuzzy (low-confidence) matches among the *policy-kept* files
only. Designer's review gate keys on that count, not the raw
`stats.low_confidence`. A low-confidence header in a skipped file
(autotools/libtool boilerplate carrying a GPL-with-exception
notice) therefore does not force the recipe to `needs_review`:
the policy that already decided the file's license is noise also
decides its ambiguity is noise.

Per-recipe override hatch lives in `recipe.toml`:

```toml
[license_scan]
extra_include = ["vendor/sdl2/"]  # include despite default skip
extra_skip = ["doc/examples/"]    # skip despite default include
override_aggregate = "MIT"        # last-resort manual override;
                                  # use sparingly, reviewer-visible
```

`override_aggregate` is for the rare case where the scan finds
something correct that the operator wants to overrule (e.g. a
project bundles GPL example code but the package shipped doesn't
include it). The full per-file scan still appears in the report
for auditability; only the headline aggregate changes.

## Authoritative blacklist + translations

Ported verbatim from autospec, then maintained in-tree:

- **`license_blacklist`** -- tokens that look license-ish but
  carry no version / specificity information (`BSD`, `GPL`,
  `License`, `The`, `Version`, etc.). When the agent returns a
  proposed SPDX via `resolve_unknown`, the value runs through
  this blacklist; matches are rejected with a tool error asking
  the agent to commit to a specific versioned SPDX. Forces "I
  can't tell" to be surfaced honestly instead of laundered into a
  vague-but-accepted answer.
- **`license_translations`** -- canonicalization map from
  loosely-written license strings to canonical SPDX
  (`Apache 2.0` -> `Apache-2.0`, `GPLv3` -> `GPL-3.0-only`, etc.).
  Applied to agent responses before storage. Catches the LLM's
  natural sloppy phrasing.
- **Current GNU ids.** After translation, the deprecated GNU forms
  are rewritten before validation and storage: `GPL-2.0+` ->
  `GPL-2.0-or-later`, bare `GPL-2.0` -> `GPL-2.0-only`, likewise
  for LGPL, AGPL and GFDL. A booking, an opinion or a translation
  target is never refused for the old spelling, and no stored
  value carries it.

Both files are checked into the crate and editable by anyone
running `license-mcp`; new entries are reviewed at promotion
time same as patterns.

## MCP tool surface

Every tool is one or more `license-api` requests made with the
binary's token, so a tool needs the role of the route behind it (see
the route table below). Roles do not form a single ladder: Admin
satisfies every role here; Curator satisfies Submitter and Viewer but
not Operator; Operator and Submitter satisfy only Viewer. A Submitter
or Viewer token can therefore use the read tools and nothing else.

Read-only tools (no journal writes; Viewer):

| Tool | Role | Args | Returns |
|---|---|---|---|
| `unknown_group_list` | viewer | `limit?: int` (default 200, 0 = no cap) | the unresolved queue, one entry per distinct notice, most files first: `representative` (the unknown id the decide tools take), `notice` (<= 400 chars), `label`, `snippet_head` (<= 1200 chars), the scanner's suggestion, any advisory `opinion` |
| `pattern_list` | viewer | `status?: candidate|proposed|curated|retired` | `{count, patterns: [{id, spdx, status, hit_count, created_by, created_at, decided_by, decided_at, retire_reason, snippet_head, retired_from?}]}`, oldest first |
| `pattern_inspect` | viewer | `id: string` | full pattern row including snippet text + its `pattern_events` history |
| `corpus_stats` | viewer | -- | pattern counts per status plus `total` |
| `blacklist_list` / `translation_list` | viewer | `include_retired?: bool` | the curated lists, active-only by default |

The scan tool (writes; Operator):

| Tool | Role | Args | Returns |
|---|---|---|---|
| `scan` | operator | `submissions: [{label: string, bytes_base64: string}], policy?: {extra_skip?, extra_include?, override_aggregate?}` | `{scan_id, aggregate, stats, unknowns_persisted, unknowns_files, unknowns_discarded_no_signal}`; not the per-file report |

`scan` is not read-only and not safe for ad-hoc agent use: it runs a
`scan/begin` -> `scan/chunk` (16 submissions per chunk) ->
`scan/finish` session, and finish writes a `scans` row, one
`unknowns` row per distinct notice, and bumps tier-3 `hit_count`s
(which feed the curated promotion gate). A failed chunk sends
`scan/abort`. All four routes are Operator-gated, so a Submitter,
Viewer or Curator token is refused with 403. Read the queued
unknowns with `unknown_group_list`.

Decide / mutate tools (write the journal; Curator):

| Tool | Role | Args | Returns |
|---|---|---|---|
| `resolve_unknown` | curator | `unknown_id, spdx, decided_by, snippet?` | inserts the snippet as a Candidate pattern and stamps the unknown resolved; the pattern matches only after `pattern_promote` |
| `exclude_unknown` | curator | `unknown_id, decided_by` | the "no license" disposition (see below): suppresses the unknown's exact snippet; books no pattern, no SPDX |
| `pattern_promote` | curator | `id, decided_by, note?` | candidate -> proposed -> curated lifecycle step |
| `pattern_retire` | curator | `id, decided_by, reason` | marks the pattern retired; future scans skip it but past reports replay deterministically |
| `blacklist_add` / `blacklist_retire` | curator | `token, decided_by` (+ `reason` to retire) | edits the curated blacklist |
| `translation_add` / `translation_retire` | curator | `from_string, to_string, decided_by` / `from_string, decided_by, reason` | edits the curated translations map |

The schemas still require `decided_by`, but every decide call is a
`license-api` request and the server stamps the actor from the token's
`sub`; a `decided_by` in the body is ignored. Reversing an exclusion
(`POST /license/v1/excluded/{id}/retire`), filing an opinion, scan
detail and the reference routes are HTTP-only.

Source of truth is the SQLite journal at
`/var/lib/dispatcher/license/journal.sqlite`. Only `license-api` opens it; the
`license-mcp` binary is a client of `license-api` over
`/run/license-api/license-api.sock` with a PASETO token from
`--token-file` (default `$XDG_CONFIG_HOME/dispatch/license-token`). The
journal can be inspected with `sqlite3` for debugging, but the API is the
supported mutation path.

## The "no license" disposition (`exclude_unknown`)

`resolve_unknown` is for a snippet that IS a license but isn't yet
recognized. The other case is a snippet that trips the
grant-language gate (so it persists as an unknown) but is **not a
license grant at all**: a "see the COPYING file for terms"
reference, a notice with no permission grant, a false positive.
A curator must be able to say "no license here" without inventing
an SPDX, and have that exact snippet never resurface.

`exclude_unknown` (and the `POST /unknowns/{id}/exclude` route /
the dispatch-web "no license" button) is that disposition. It is
**content-addressed suppression** keyed on the snippet text
(migration `0007_excluded_snippets`):

- The unknown's exact snippet is recorded in `excluded_snippets`
  (UNIQUE on the text), active immediately -- the curator's
  decision is the gate, there is no candidate->proposed promote
  step. Every still-queued unknown carrying that snippet is
  cleared at once, not one row at a time.
- The scan ladder loads the active set at `scan/begin` (frozen per
  session, like the corpus snapshot) and checks it before emitting
  any unknown. A hit is classified `DetectionSource::Excluded`:
  **no unknown row, and no SPDX**. Only would-be unknowns are
  checked -- a real match at any tier is never suppressed.
- Because the snippet contributes no SPDX (it sits in the
  aggregator's no-signal arm alongside `NoMatch`), the package
  expression **never shows a `NONE` or `NOASSERTION` on its
  account**. "No license here" is the absence of a contribution,
  not a `NONE` token in the SPDX string.
- Reversible: `excluded_retire` (mandatory reason; the row stays
  for replay determinism) takes the snippet back off the active
  set, so it can surface again on the next scan. List active
  suppressions with `GET /license/v1/excluded`.

This is a sibling of the blacklist (a curated suppression list)
but keyed on snippet content rather than an SPDX token.

## Human review surface (`license-api`)

The crate ships a second binary, `license-api`, alongside the MCP
server. It is the human-facing twin of the agent-facing MCP server:
the same dual-surface-over-one-journal split designer uses
(`designer-mcp` + `designer-api`). `license-api serve` takes no
data-dir argument: it opens the journal from the fixed deployment layout
and exposes a small RBAC-gated HTTP API over a Unix socket
(`/run/license-api/license-api.sock`) that `dispatch-web` proxies at
`/license/v1/*` for the corpus-review SPA. It is sync `tiny_http`, no
async runtime, mirroring `designer-api`. At startup a missing
`/var/lib/dispatcher/license/reference` prints a warning and serves on the bundled
templates (run `license-api seed-reference`); any other error reading it
refuses to start.

`license-api seed-reference [--if-empty]` (also run by `dispatch init`)
fetches a pinned spdx/license-list-data release tarball
(`reference::SPDX_TARBALL_URL`, today tag v3.29.0) and refuses it unless
it hashes to the sha256 compiled in beside the URL
(`SPDX_TARBALL_SHA256`). The texts extend every build's tier-2 matching
store, so they decide license classification in shipped manifests: a
moving branch would let an upstream compromise reclassify packages, and
two nodes seeded on different days would disagree. The pin is bumped by
hand, URL and digest together. The body is capped at 128 MiB, each text
at 1 MiB and all texts together at 64 MiB; past any cap the seed fails
and writes nothing. It then unpacks the SPDX texts and the compiled-in `LicenseRef-*` bodies into a
sibling staging directory and renames it over `reference/` only once
both are complete. A fetch that fails partway leaves the live directory
untouched, so `--if-empty` never mistakes a partial set for a seeded one.
A re-seed replaces the whole directory: a text SPDX dropped goes with it.

Authorization uses the shared `dispatch-token` crate (PASETO verify +
role check) behind `uds-http`'s `guard`. The corpus is **global**, not registry-scoped, so only the
role is checked -- no registry/stage-repo scope target. The decision
actor on a promote/retire is stamped from the verified token `sub`,
never the request body.

| Method + path | Role | Purpose |
|---|---|---|
| `GET /license/v1/healthz` | public | liveness (no token) |
| `GET /license/v1/corpus_stats` | viewer | counts per status + total |
| `GET /license/v1/patterns` | viewer | patterns oldest first, optional `?status=`; summary rows (id, spdx, status, hit_count, who/when, retire_reason, snippet_head, `retired_from` on a retired one) |
| `GET /license/v1/patterns/{id}` | viewer | one pattern, full snippet + event history |
| `POST /license/v1/patterns/{id}/promote` | curator | candidate -> proposed -> curated (proposed -> curated needs `hit_count` >= 5); optional `note` |
| `POST /license/v1/patterns/{id}/retire` | curator | retire with a mandatory `reason` |
| `GET /license/v1/scans/{id}` | viewer | one scan's record: the counts row plus the unknowns it emitted (label, snippet, suggestion, resolution state, opinion) |
| `GET /license/v1/unknowns/groups` | viewer | the unresolved queue grouped by notice, most files first; `?limit=` (default 200, 0 = no cap) |
| `POST /license/v1/unknowns/{id}/resolve` | curator | `{spdx, snippet?}` -- book the unknown: translate, blacklist, validate, seed a Candidate pattern, stamp the unknown resolved |
| `POST /license/v1/unknowns/{id}/exclude` | curator | the "no license" disposition: suppress this unknown's exact snippet (no pattern, no SPDX); clears every queued row carrying it |
| `POST /license/v1/unknowns/{id}/opinion` | submitter | file an advisory opinion on the unknown's snippet: `{spdx: string or null, confidence, rationale, model}`; the SPDX goes through the booking policy (translate, blacklist, validate); `null` reads "not a license grant" |
| `GET /license/v1/excluded` | viewer | active "no license" suppressions (id, snippet head, label, who/when) |
| `POST /license/v1/excluded/{id}/retire` | curator | lift a suppression with a mandatory `reason` |
| `GET /license/v1/blacklist` | viewer | blacklist tokens; `?include_retired=true` adds retired ones |
| `POST /license/v1/blacklist` | curator | `{token}` -- add (or un-retire) a blacklist token |
| `POST /license/v1/blacklist/retire` | curator | `{token, reason}` -- retire a blacklist token |
| `GET /license/v1/translations` | viewer | translation rules; `?include_retired=true` adds retired ones |
| `POST /license/v1/translations` | curator | `{from_string, to_string}` -- add (or un-retire) a rule; `to_string` must parse as SPDX |
| `POST /license/v1/translations/retire` | curator | `{from_string, reason}` -- retire a rule |
| `GET /license/v1/reference` | viewer | reference ids: `licenses` (bundled, most common first) and `extra` (seeded on-disk texts) |
| `GET /license/v1/reference/{id}` | viewer | reference text for an SPDX id or expression (percent-encoded); an expression returns every component's body under a `==== <id> ====` banner; ids resolve case-insensitively, `+` as `-or-later`, and through SPDX's `deprecated_` copies |
| `POST /license/v1/reference/rank` | viewer | `{snippet, limit?}` -- the review picker's candidate shortlist for a snippet |
| `POST /license/v1/scan/begin` | operator | open a chunked scan session; snapshots the custom corpus and the active exclusions (one frozen set per session) |
| `POST /license/v1/scan/chunk` | operator | `{session_id, submissions: [{label, bytes_base64}]}` -- run the ladder over one chunk; 1 MiB per-file cap |
| `POST /license/v1/scan/finish` | operator | aggregate (optional `policy`), persist the scans row + one unknown per distinct notice, bump tier-3 hit counts; returns `{scan_id, aggregate, stats, unknowns_persisted, unknowns_files, unknowns_discarded_no_signal}` |
| `POST /license/v1/scan/abort` | operator | `{session_id}` -- drop a session without persisting |

Every MCP tool maps onto one of these routes (`scan` onto the four
`scan/*` routes); `license-mcp` holds no curation logic of its own.
The opinion, scan-detail, excluded-retire and reference routes have no
MCP tool. The
`scan/*` session routes are the machine-caller surface: designer's
daemon scans whole source trees through them chunk by chunk (one
JSON POST cannot carry a gcc-sized tree). Sessions accumulate
in-memory and persist nothing until finish; chunks for one session
are sequential by contract (the session is popped during CPU-bound
matching); at the cap (8 open sessions) a new begin evicts the
oldest -- a crashed caller's leftover, since live sessions finish
in seconds-to-minutes.

## Scan flow per file

```
input bytes
    |
    v
1. SPDX tag regex over first ~30 lines and any line containing
   "SPDX-License-Identifier:"
       -> if found: per_file[label] = {spdx, source: "spdx_tag"}
          skip remaining tiers
   then, for a Cargo.toml / package.json / pyproject.toml, the
   declared license field when it parses as an SPDX expression
       -> per_file[label] = {spdx, source: "manifest"}
    |
    v
1.5 short-form notice over the first 16 KiB, normalized (lowercase,
   punctuation and comment markers collapsed to single spaces):
   a. the standard-notice table -- verbatim sentences, fragments
      matched in order within a short gap
       -> per_file[label] = {spdx, source: "standard_notice"}
   b. otherwise the GNU grammar: a family mention directly after
      grant phrasing ("the terms of the", "licensed under", ...),
      its version, and its later-clause
       -> per_file[label] = {spdx, source: "gnu_notice"}
   Abstains on exception riders, negated grants, a second license
   beside the notice, an unreadable version, or a snippet cut off
   before the later-clause. NEWS / ChangeLog / HISTORY / CHANGES
   are not read: they record relicensings, not the file's terms.
    |
    v
2. askalono::detect against the builtin SPDX template store
       -> if score >= HIGH_CONFIDENCE:
            per_file[label] = {spdx, source: "askalono_builtin"}
            skip remaining tiers
    |
    v
2.5 the same builtin store over the file's leading comment block
   alone -- a full license text in a source header is diluted below
   the threshold by the code after it. Only when the file opens with
   a real comment block shorter than the file, the block grants
   something, and neither notice reader sees a license in it too (a
   second notice in the same header).
       -> if score >= HIGH_CONFIDENCE:
            per_file[label] = {spdx, source: "askalono_header"}
            skip remaining tiers
    |
    v
3. askalono::detect against license-mcp's custom Store built
   from the journal's curated + proposed patterns
       -> if score >= HIGH_CONFIDENCE:
            per_file[label] = {spdx, source: "askalono_custom",
                               pattern_id}
            increment pattern hit_count
            skip remaining tiers
    |
    v
3b. low confidence: a tier-2 or tier-3 askalono match that scores
    in `[LOW_CONFIDENCE, HIGH_CONFIDENCE)` does NOT auto-accept.
    per_file[label] = {source: "low_confidence", low_confidence:
    {spdx, score}} -- and the file is ALSO emitted to `unknowns`
    with a stable id, its captured snippet, and `suggested_spdx` set
    to the match. This is the curation path: the agent confirms
    the suggestion (or corrects it) via `resolve_unknown`, which
    seeds a tier-3 header-snippet pattern; once a human promotes
    it, the next `scan` of that header matches at high confidence.
    The aggregate still treats a low_confidence per-file verdict
    as no-signal until that promotion lands -- the human gate is
    deliberate.
    |
    v
4. residue: emit to `unknowns` with a label, a snippet (the
   captured license header -- see "Snippet capture" below), a
   stable id, and no `suggested_spdx`
   (the agent must determine the SPDX from the snippet). The agent
   calls `resolve_unknown` to classify; the next `scan` of the
   same bytes hits tier 3 once the pattern is promoted.
```

`unknowns` therefore carries two kinds of resolvable item,
distinguished by `suggested_spdx`: true residue (absent) and
low-confidence matches (present). Both ride the same
`resolve_unknown` + pattern-lifecycle machinery.

### Snippet capture

The snippet on an `unknowns` entry (residue or low-confidence) is
the file's leading **license comment header**, not a blind byte
prefix. Capture is comment-aware: when a file opens with a comment
(`/* */`, `//`, `;`, or a non-preprocessor `#` line), the snippet
is the leading run of comment + blank lines up to the first line of
real code -- so an OpenBSD-style header keeps its `$OpenBSD$` RCS
tag line, the blank, and the full license block, then stops at the
first `#include`. Files that do not open with a comment (plain
`LICENSE` / `COPYING`, data files, code-first sources) keep the
captured head as-is. An 8192-byte ceiling backstops both paths.
This keeps the seeded tier-3 pattern free of trailing source, which
both reads better in review and gives askalono a cleaner template.

A file with no recognizable license content (random data, binary
asset, build artifact, image) gets `{spdx: null, source: "none"}`
in the per-file report. The aggregator can choose how to treat
those; the default ignores them.

## Caller contract

Callers (designer, dispatcher, an ad-hoc CLI) own:

- Fetching the tarball.
- Unpacking into ephemeral memory or a tmpfs (NOT the corpus dir).
- Enumerating files. License-mcp expects a `label` per file that
  is the file's relative path inside the tree; this is what the
  per-file report keys on and what aggregation policy filters
  against.
- Reading bytes (cap individual files at some sensible limit,
  e.g. 1 MiB; license-mcp will refuse oversized submissions with
  a tool error since license text never needs that much).
- Discarding the unpacked tree after submission.

License-mcp does not unpack, does not fetch, does not touch
disk except its own data dir. Process is landlock-safe with
read-only access to `/` and read-write only to `/var/lib/dispatcher/license/`.

## Persistence

`/var/lib/dispatcher/license/journal.sqlite` -- SQLite with WAL mode, schema
versioned, same protocol as designer's journal. Tables:

- `patterns`: `id, snippet_text, spdx, status, created_by,
   created_at, decided_by, decided_at, hit_count, retired_at,
   retire_reason`
- `pattern_events`: append-only audit log of status transitions
- `scans`: `id, started_at, finished_at, submission_count,
   matched_count, unknown_count, summary_json`
- `unknowns`: `id, scan_id, label, snippet, created_at,
   suggested_spdx, suggested_score, occurrences, group_key,
   resolved_by_pattern_id, resolved_at, resolved_by_tier,
   resolved_spdx` -- one row per distinct notice per scan, the
   rest counted in `occurrences`
- `blacklist`: `token, decided_by, decided_at, retired_at,
   retire_reason`
- `translations`: `from, to, decided_by, decided_at, retired_at,
   retire_reason`
- `excluded_snippets`: `id, snippet_text (UNIQUE), label_sample,
   decided_by, decided_at, retired_at, retire_reason` -- the "no
   license" suppression set (migration 0007)
- `opinions`: `id, snippet, unknown_id, spdx, confidence,
   rationale, model, decided_by, created_at` -- advisory readings
   keyed on the snippet (migration 0010); append-only

Atomic-rename writes apply to any plain-file artifact that lives
alongside the journal (same protocol as `STATUS.toml`).

## Advisory opinions (`license-opinion`)

A review item the deterministic tiers cannot answer waits for a
human with, at best, a similarity score. An opinion is a second
reader's answer filed beside it -- the SPDX expression it would
book (or none: "not a license grant"), its confidence, and a
one-line rationale -- so the reviewer starts from a reasoned
proposal.

- **Storage.** `opinions` (migration 0010), append-only, keyed on
  the snippet text: the same header in a later scan shows the
  opinion already filed; the newest row per snippet is shown. The
  scan detail and the grouped queue carry it per unknown.
- **Advisory only.** Nothing books, resolves, or aggregates from
  an opinion. The review surface offers it first (the book-as
  field opens on it, the resolve form offers it as a chip); a
  human still clicks. The scan detail offers one shorthand: pick a
  confidence (95, 90 or 80% and up) and book every open unknown
  whose opinion reaches it as that opinion says -- the SPDX it names,
  or "no license" (exclude) for a null one -- after a confirm that
  lists what each would book. Each is still its own book or exclude
  call, attributed to the curator.
- **The reader.** `license-opinion run` is an operator-side
  client, installed as a per-user systemd timer
  (`contrib/systemd/user/`) under the account whose model access
  pays for it. For each needs_review scan designer-api lists, it
  collects the open items -- one per distinct snippet, grant
  language present, in a file the default policy keeps, no
  opinion yet -- and asks a model in batches through
  [`opinion-llm`](opinion-llm.md): any stdin-to-stdout command the
  operator names, or the Claude CLI by default; tool-less, no
  session, no MCP servers, no project instructions, the reply held
  to a JSON schema and every field checked again here. Each answer is filed through the opinion
  route, which is Submitter-gated: the least role that writes
  without deciding. The timer runs with its own tokens -- Submitter
  for license-api, Viewer for designer-api -- so it cannot book,
  exclude, or resolve anything.

## Out of scope

- Generating recipes. License-mcp is a *consultant*; recipe
  authoring lives in designer.
- Re-validating askalono's verdicts. license-mcp trusts the
  detector; if askalono is wrong on a builtin template, that's
  an askalono bug, not a license-mcp one.
- Calling a model from a server. The server binaries
  (license-api, license-mcp) never call a model; license-mcp
  talks MCP and the agent on the other end is whatever the
  operator runs. The one model-backed path is the operator-side
  `license-opinion` client (see "Advisory opinions").
- Mass-edit operations across the corpus. Pattern lifecycle moves
  one row at a time; deliberate.

## Acceptance for MVP

- [ ] `scan` returns a deterministic per-file report for a given
      corpus + input.
- [ ] SPDX-tag detection short-circuits all other tiers.
- [ ] askalono builtin + custom stores both wire correctly; a
      `resolve_unknown` round-trip causes the next scan of the
      same bytes to match the new pattern.
- [ ] `pattern_promote` / `pattern_retire` lifecycle works and
      is exercised in tests.
- [ ] Default aggregation policy excludes the documented skip
      paths.
- [ ] Per-recipe `[license_scan]` overrides parse and apply.
- [ ] Blacklist rejects vague SPDX values from agent responses
      with an actionable error.
- [ ] Coverage >=90%.
- [ ] One end-to-end test: scan a real upstream tarball
      (libxcrypt or similar), confirm the per-file report covers
      every file, confirm the aggregate matches the upstream's
      declared license.

## Notes on dependencies

- `askalono` (external crate) -- the detection engine. Direct
  dep, same way `autobuilder-license` uses it.
- `autobuilder-license` -- internal dep for the Store API and any
  shared helper types as MVP fills in. Initial scaffold may
  depend only on `askalono` directly; the autobuilder-license dep
  joins when the custom-store integration lands.
- `rusqlite` 0.32 bundled -- same convention as designer; keeps
  reproducibility CI gate independent of host sqlite.
- `ulid` 1 for journal row ids.
- `serde` + `toml` + `serde_json` for MCP wire + config parsing.
- `thiserror` for the error enum.
- The MCP JSON-RPC server uses the same minimal stdio dispatch
  designer-mcp uses; no separate MCP framework dependency.

## Open questions deferred to implementation

- Whether dispatcher invokes license-mcp during the build
  pipeline (as a refinement on top of autobuilder-license inside
  autobuilder-core) or whether build-time stays askalono-only and
  license-mcp is purely a scaffold-time tool. Both are
  defensible; defer until the scaffold-time flow is working
  end-to-end and we have a real-world signal on whether the
  build-time gate misses things scaffold-time would have caught.
- Whether the corpus + the autobuilder-license builtin store
  ever merge. Likely not in MVP; revisit after a few hundred
  recipes have grown the corpus.
- Whether to expose a `scan_path` variant alongside `scan` for
  trusted callers (e.g. dispatcher inside an already-sandboxed
  worker). Deferred -- send-style only for MVP; path-style adds
  a sandboxing surface that's easier to leave out than to remove
  later.
