# designer

> **Crate name:** `designer`. **Companion binary:** `designer-mcp` (read-mostly
> MCP server). All operator-facing references use `designer`; crate-name
> references use `designer`. The companion binary is always named `designer-mcp`.

**Layer:** Recipe-authoring infrastructure
**Sizing:** XL (~12-16 weeks across multiple slices; first usable slice ~4 weeks)
**Status:** Design (this document is the spec; no code yet).

## Purpose

An autonomous recipe-crafting agent. Given a **closure** -- a goal
like "build everything required for the gnome desktop, from a stage1
sysroot" -- designer plans the dependency graph, generates a
candidate recipe per target, dispatches scratch builds via the
existing [`dispatcher`](dispatcher.md) HTTP+SSE API, classifies
outcomes, mutates recipes based on accumulating knowledge, and
escalates to a human when it gets stuck. It is **the** scalable
answer to the otherwise unbounded "write a recipe for each of the
thousands of packages we need" problem.

Designer is **not** a maintainer. It iterates freely inside a
designer-only working area; landing a recipe in the canonical
recipe tree always requires human review (see [Autonomy tiers]
(#autonomy-tiers)). It also records *everything* it tries -- not
just the winners -- so the negative space is mineable when tuning
the autonomy slider later.

The integration story has three pieces:

- **`designer`** -- the long-lived agent process. Owns the design
  loop, the SQLite journal, the candidate working tree, and the
  knowledge-base curation logic.
- **`designer-mcp`** -- a separate, lightweight MCP server. Holds a
  read-only handle on the journal SQLite and exposes the
  inspection + decision surface defined in
  [MCP tool surface](#mcp-tool-surface). Survives designer
  crashes (read-only inspection always works) and queues
  decide-class calls in the journal for designer to pick up.
- **Dispatch UI proposal review** -- the human-side workflow,
  living in dispatch's CLI/UI, where you review proposals and
  promote a winning candidate from `data/designer/candidates/`
  into `data/recipes/<registry>/recipes/<name>/`. The
  copy-and-git-add is mechanical; the `git commit` is yours.

The interactive "tap into Claude when stuck" pattern works like
this: when designer creates a `blocks` row, a human starts a
Claude Code session, attaches to `designer-mcp` over MCP, browses
the block detail (full attempt ladder + log excerpts + what was
tried), then either resolves the block with an instruction
(`block_resolve(id, instruction)`) or edits Rust code in the
workspace and resolves with `Retry`. Designer doesn't need to
know whether code changed -- it just re-enters the loop with
whatever is on disk now.

## Position in architecture

Tier 5 (above dispatcher, autobuilder-core, autobuilder-deps;
consumer of every Tier 1-4 piece).

```
human <-> Claude Code <-> designer-mcp ---read--> data/designer/journal.sqlite
                                  \                      ^
                                   \                     |
                                    \--signal/UDS---> designer ----HTTP---> dispatcher
                                                          |
                                                          v
                                                  data/designer/candidates/
                                                  data/designer/closures/
                                                  data/designer/knowledge/
```

Reads upstream sources, writes only inside `data/designer/`.
Cannot touch `data/recipes/.../` (canonical tree), nor `target/`,
nor Rust source. Cannot start or stop the dispatcher; cannot
publish to stage repos; cannot delete journal rows. The only
ambient capability designer has on the wider system is calling
the dispatcher HTTP+SSE API and reading event streams back.

## Authoritative references

- Dispatcher orchestration: [`design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md).
- Recipe shape: [`design/recipes.md`](../design/recipes.md).
- Catalog model: [`design/catalog.md`](../design/catalog.md).
- Component status protocol: [`design/status.md`](../design/status.md).
- Workspace conventions: [`../CLAUDE.md`](../../CLAUDE.md).

The autonomy and human-gate rules below are policy decisions, not
deductions from existing design docs; they originate here and
this section is their canonical statement.

## Autonomy tiers

Designer's actions split into three tiers by blast radius. Each
tier has a different gate:

| Tier | Scope                                          | Gate                         |
|------|------------------------------------------------|------------------------------|
| 1    | Recipe-only edits in `data/designer/candidates/` | Autonomous within attempt budget |
| 2    | Promotion: candidate -> canonical recipe tree   | Human review in dispatch UI; designer never commits |
| 3    | Rust changes (probes, autobuilder-core, pkg-sandbox, ...) | Block-and-wait; human + Claude Code session resolves |

**Tier 1 (autonomous)** covers the iteration inner loop: write
`recipe.toml` / `sources.toml` / `overrides.toml` / `patches/` to
a candidate directory, dispatch a scratch build, observe verdict,
mutate, repeat. Cap is the per-target attempt budget
([Attempt budget](#attempt-budget)). Tier 1 writes never touch
files outside `data/designer/`.

**Tier 2 (human-gated promotion)** turns a winning Tier-1
candidate into a row in the canonical recipe tree. Designer
writes a `proposals` row pointing at the winning attempt; a human
reviews via the dispatch UI's proposal surface; on approve, the
dispatch UI mechanically copies `data/designer/candidates/<name>/<attempt-id>/`
to `data/recipes/<registry>/recipes/<name>/` and runs `git add`.
The human still drives the `git commit`. Designer is not in the
git workflow at all.

**Tier 3 (block-and-wait)** is for everything that requires
mutating non-recipe code: a probe needs a new build-system
detector, autobuilder-core needs a new phase, pkg-sandbox needs a
new mount, etc. Designer writes a `blocks` row with full context,
sets the target state to `blocked`, and waits. A human (often with
a Claude Code session over `designer-mcp`) reviews, edits Rust,
commits, and calls `block_resolve(id, Retry)`. Designer re-enters
the loop and uses whatever's on disk now.

The cleanest invariant: **designer never writes a Rust file**,
**designer never writes inside `data/recipes/.../recipes/`**, and
**designer never runs `git`**. Three mechanical bans, three
distinct human gates.

## Closures as the planning unit

A **closure** is a long-lived goal: a named set of packages
designer is committed to building, plus the topological order in
which to attempt them. A closure spec lives at
`data/designer/closures/<name>/closure.toml` and is committed to
the repo (the goal is a project artifact; the iteration is not).

```toml
# data/designer/closures/gnome/closure.toml
[closure]
name        = "gnome"
description = "Full GNOME desktop atop stage1"
base_stage  = "stage1"

[[seeds]]
name     = "gnome-shell"
upstream = "https://download.gnome.org/sources/gnome-shell/47/gnome-shell-47.0.tar.xz"

[[seeds]]
name     = "mutter"
upstream = "..."

# Optional pin -- if absent, designer takes upstream latest matching
# the version policy in the catalog.
```

Designer's planner expands seeds into a full transitive closure by
asking each candidate target for its `build_deps.needed` (which
the recipe declares; for first-attempt recipes, designer infers
from `pkg-config` / `configure --help` / cmake's `find_package`
output, then asks for human confirmation on novel deps). The
expansion result lands as one `targets` row per package, with
`topo_rank` populated.

Designer works leaves first, keeps independent subtrees moving in
parallel up to dispatcher's worker capacity, and pauses any
subtree rooted at a `blocked` target (downstream of a block, the
subtree waits; sideways of a block, work continues).

A closure ends in one of:

- **completed** -- every target promoted into the canonical tree.
- **abandoned** -- explicitly given up on (you don't ship gnome
  after all). Designer doesn't decide this; only a human does
  via `closure_abandon(name)`.
- **paused** -- temporary halt (you're working elsewhere). Resume
  with `closure_resume(name)`.

## Attempt budget

Designer's per-target attempt budget is a config knob, not a
hardcoded constant. Lives in `data/designer/config.toml`:

```toml
[explore_budget]
# Vague "novel failure" -- cast a wide net, try lots of common
# autoconf/cmake/meson knobs before surfacing.
default          = 20

# A known curated rule already says what to try; if the rule
# fires the build still has a few rounds to make it stick.
known_pattern    = 3

# Rule applied but didn't help on first try -- try variations
# before surfacing.
known_pattern_2x = 6

# Long-running compile (>10min); fewer rounds because each one
# is expensive.
expensive_build  = 10
```

The actual classifier picks a budget per attempt based on
failure verdict + wall-clock duration. The journal records the
budget that was in effect, so we can later mine "how many attempts
did we burn before resolution, by failure class" and re-tune.

When the budget is exhausted without resolution, designer creates
a `blocks` row with `kind = "budget_exhausted"` and the full
ladder. The connected Claude session sees every mutation tried
plus its log excerpt in one MCP call.

## data/designer/ layout

Tracked (committed to the repo):

```
data/designer/
    config.toml                # attempt budgets, dispatcher endpoint,
                               # closure parallelism limit
    closures/<name>/
        closure.toml           # goal spec
    proposals/<id>.toml        # recipe + rule promotions awaiting review
    knowledge/
        curated/<slug>.toml    # promoted rules (the "ruleset")
```

Untracked (gitignored; per-clone working state):

```
data/designer/
    journal.sqlite             # the design journal (WAL mode)
    journal.sqlite-wal
    journal.sqlite-shm
    candidates/<name>/<attempt-id>/
        recipe.toml
        sources.toml
        overrides.toml
        patches/
    knowledge/candidate/<slug>.toml
    work/                      # transient; ULID-named scratch
    logs/                      # full build logs (the journal stores
                               # only excerpts; pointers to files here)
```

The split mirrors the recipe model: intent is committed
(closures, proposals, curated rules), iteration is not (attempts,
candidates, logs, candidate rules). Two `.gitignore` lines under
`data/designer/`.

## Design journal schema

SQLite, WAL mode, FK on. ULIDs everywhere so rows sort
chronologically without join gymnastics.

```sql
CREATE TABLE closures (
    id          TEXT PRIMARY KEY,           -- ULID
    name        TEXT NOT NULL UNIQUE,
    spec_path   TEXT NOT NULL,              -- data/designer/closures/<name>/closure.toml
    state       TEXT NOT NULL,              -- active | paused | completed | abandoned
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE targets (
    id            TEXT PRIMARY KEY,
    closure_id    TEXT NOT NULL REFERENCES closures(id),
    name          TEXT NOT NULL,
    upstream      TEXT NOT NULL,
    topo_rank     INTEGER NOT NULL,         -- 0 = leaf
    state         TEXT NOT NULL,            -- pending | building | proposed
                                            -- | promoted | blocked | abandoned
    attempts_used INTEGER NOT NULL DEFAULT 0,
    blocked_on    TEXT REFERENCES blocks(id),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(closure_id, name)
);

CREATE TABLE attempts (
    id            TEXT PRIMARY KEY,
    target_id     TEXT NOT NULL REFERENCES targets(id),
    parent_id     TEXT REFERENCES attempts(id),       -- mutation ladder
    recipe_path   TEXT NOT NULL,            -- data/designer/candidates/<name>/<id>/
    mutation      TEXT NOT NULL,            -- JSON: diff vs parent
    rule_id       TEXT REFERENCES knowledge_rules(id),
    run_id        TEXT,                     -- dispatcher run id (NULL pre-dispatch)
    started_at    TEXT,
    finished_at   TEXT,
    verdict       TEXT,                     -- pass | fail_configure | fail_compile
                                            -- | fail_link | fail_test | fail_repro
                                            -- | fail_classify | fail_dep_missing
                                            -- | timeout | error
    error_excerpt TEXT,                     -- <=4KB
    log_path      TEXT,                     -- data/designer/logs/<id>.log
    budget_class  TEXT,                     -- default | known_pattern | ...
    created_at    TEXT NOT NULL
);

CREATE TABLE proposals (
    id                  TEXT PRIMARY KEY,
    target_id           TEXT NOT NULL REFERENCES targets(id),
    winning_attempt_id  TEXT NOT NULL REFERENCES attempts(id),
    rationale           TEXT NOT NULL,      -- designer's summary
    state               TEXT NOT NULL,      -- pending | approved | rejected | withdrawn
    created_at          TEXT NOT NULL,
    decided_at          TEXT,
    decided_by          TEXT,               -- "auke" or "claude-session-<id>"
    decision_note       TEXT
);

CREATE TABLE blocks (
    id              TEXT PRIMARY KEY,
    target_id       TEXT REFERENCES targets(id),       -- NULL for closure-level
    closure_id      TEXT REFERENCES closures(id),      -- NULL for target-level
    kind            TEXT NOT NULL,          -- novel_failure | rust_change_needed
                                            -- | conflicting_options | license_unclear
                                            -- | upstream_choice | budget_exhausted
                                            -- | dep_inference_uncertain
    summary         TEXT NOT NULL,          -- one-liner
    detail          TEXT NOT NULL,          -- full prose context
    attempts_ladder TEXT NOT NULL,          -- JSON [attempt_id, ...]
    state           TEXT NOT NULL,          -- open | resolved | withdrawn
    created_at      TEXT NOT NULL,
    resolved_at     TEXT,
    resolved_by     TEXT,
    resolution      TEXT                    -- free-form instruction
);

CREATE TABLE knowledge_rules (
    id                    TEXT PRIMARY KEY,
    slug                  TEXT NOT NULL UNIQUE,   -- "autoreconf-stale-config-guess"
    state                 TEXT NOT NULL,          -- candidate | curated | retired
    description           TEXT NOT NULL,
    condition             TEXT NOT NULL,          -- JSON pattern (verdict + regex + recipe shape)
    mutation              TEXT NOT NULL,          -- JSON action (recipe diff)
    successes             INTEGER NOT NULL DEFAULT 0,
    failures              INTEGER NOT NULL DEFAULT 0,
    derived_from_block_id TEXT REFERENCES blocks(id),
    created_at            TEXT NOT NULL,
    promoted_at           TEXT,
    promoted_by           TEXT
);

CREATE TABLE rule_applications (
    id          TEXT PRIMARY KEY,
    rule_id     TEXT NOT NULL REFERENCES knowledge_rules(id),
    attempt_id  TEXT NOT NULL REFERENCES attempts(id),
    outcome     TEXT NOT NULL,             -- helped | neutral | harmful
    created_at  TEXT NOT NULL
);

-- Indexes (hot paths only)
CREATE INDEX idx_targets_blocked ON targets(state) WHERE state='blocked';
CREATE INDEX idx_targets_building ON targets(state) WHERE state='building';
CREATE INDEX idx_attempts_target_time ON attempts(target_id, created_at);
CREATE INDEX idx_proposals_pending ON proposals(state) WHERE state='pending';
CREATE INDEX idx_blocks_open ON blocks(state) WHERE state='open';
CREATE INDEX idx_rules_candidate ON knowledge_rules(state) WHERE state='candidate';
```

Two intentional design choices:

- **Negative attempts are never deleted.** Mining "which mutations
  historically helped" needs the failures. The journal is
  append-mostly; state transitions are updates, but rows are not
  removed.
- **Decisions are first-class rows with attribution.** `proposals.
  decided_by` and `blocks.resolved_by` capture who clicked
  through, distinguishing autonomous-Claude-decisions from
  BDFL-decisions when the autonomy slider is tuned later.

## Knowledge base lifecycle

Rules accumulate from human-resolved blocks and prove themselves
through successful applications. The lifecycle mirrors the recipe
lifecycle: candidate -> proposal -> curated.

1. A `block` is resolved by a human with `ProposeRule(spec)`. The
   resolution writes a new `knowledge_rules` row with `state =
   candidate` and `derived_from_block_id = <block.id>`. The rule's
   condition + mutation are spelled out in the resolution.
2. Designer's loop checks every new attempt against the candidate
   rule set first, then the curated set. When a candidate rule's
   condition matches, designer fires it and records a
   `rule_applications` row.
3. On success the rule's `successes` counter increments; on
   failure, `failures`. Outcomes "helped" / "harmful" feed
   confidence ratios.
4. After N successful applications without offsetting failures
   (initial N = 5, tunable via `config.toml`), designer creates a
   `proposals`-like entry for the rule itself -- it shows up in
   the dispatch UI alongside recipe proposals. A human reviews and
   `rule_promote(id)` moves the rule to `curated`.
5. Curated rules apply silently. They can be retired via
   `rule_retire(id, reason)` if they later cause regressions.

Rules live as TOML files in `data/designer/knowledge/candidate/`
or `data/designer/knowledge/curated/` so they're inspectable
without an sqlite tool. The journal carries the canonical state +
metrics; the TOML carries the rule body.

## MCP tool surface

`designer-mcp` is a separate binary, started independently from
`designer`. It holds a read-only handle on
`data/designer/journal.sqlite` plus a small notify channel (Unix
socket or SIGUSR1 + pidfile) it uses to wake `designer` when a
decision lands.

Three categories of tool:

```rust
// ---- read (always available, even if designer is down) ----
closure_list()                              -> Vec<ClosureSummary>
closure_status(name: &str)                  -> ClosureStatus
target_inspect(id: &TargetId)               -> TargetDetail        // attempt ladder + state
attempt_inspect(id: &AttemptId)             -> AttemptDetail       // mutation + verdict + excerpt
attempt_log_tail(id: &AttemptId, bytes: u32) -> String             // full-log tail
proposal_list(state: ProposalState)         -> Vec<ProposalSummary>
proposal_inspect(id: &ProposalId)           -> ProposalDetail      // diff + rationale + alternatives
block_list(state: BlockState)               -> Vec<BlockSummary>
block_inspect(id: &BlockId)                 -> BlockDetail         // ladder + log + tried
rule_list(state: RuleState)                 -> Vec<RuleSummary>
rule_inspect(id: &RuleId)                   -> RuleDetail          // pattern + firing history

// ---- decide (writes to journal + signals designer) ----
proposal_decide(id: &ProposalId, decision: Decision, note: Option<String>) -> ()
//   Decision::Approve marks the candidate ready for dispatch-UI
//   promotion. Designer is not in the git workflow; the dispatch UI
//   does the mechanical copy + `git add`. The human does the commit.
//   Decision::Reject moves target back to building; designer tries
//   another mutation.

block_resolve(id: &BlockId, instruction: BlockInstruction) -> ()
//   BlockInstruction variants:
//     Retry                  -- "I edited code; just retry"
//     TryMutation(toml)      -- "apply this specific mutation, then retry"
//     Abandon(reason)        -- "this target is hopeless"
//     ProposeRule(rule_spec) -- "this pattern is general; create a candidate rule
//                               AND apply it to this target as a mutation"

rule_promote(id: &RuleId, edits: Option<RuleEdits>) -> ()
rule_retire(id: &RuleId, reason: String) -> ()

// ---- control (rare; for operator) ----
closure_pause(name: &str)                   -> ()
closure_resume(name: &str)                  -> ()
closure_abandon(name: &str, reason: String) -> ()
target_abandon(id: &TargetId, reason: String) -> ()
target_retry(id: &TargetId)                 -> ()                   // re-enter loop
attempt_replay(id: &AttemptId)              -> RunId                // re-dispatch same recipe

// ---- audit ----
journal_query(sql: &str) -> QueryResult                              // read-only escape hatch
```

The MCP surface intentionally does **not** include recipe-editing
or code-editing tools. Those edits happen through the human's
regular Claude Code session against the workspace files:
`block_inspect` reads the situation, you switch to Edit/Write
against `autobuilder-probe-autotools/src/lib.rs` (or whatever),
commit through normal git, then `block_resolve(id, Retry)`. The
journal records *that* a Rust-change-needed block was resolved
with Retry, but not *what* was changed -- the git log already
captures that.

## designer-mcp <-> designer interaction

```
Claude Code session  --MCP-->  designer-mcp  ----read----> journal.sqlite
                                       |                       ^
                                       |                       |
                                       +--write decision row-->+
                                       |                       |
                                       +--SIGUSR1/UDS notify-->+
                                                               |
                                                          designer (woke up)
                                                          1. Picks up new decisions
                                                          2. Resumes paused target(s)
                                                          3. Continues design loop
```

When designer is down, `decide` calls succeed: the row is durably
queued in the journal. Designer picks it up on next start. Read
calls always succeed because `designer-mcp` never depends on
designer for them.

## Design loop

One target's lifecycle:

```
created -> pending
pending -> building (designer dispatches first attempt)
building -> building (mutation, retry within budget)
building -> proposed (attempt verdict = pass + repro gate green)
building -> blocked (budget exhausted, novel failure, rust change needed, ...)
blocked -> building (block resolved with Retry / TryMutation / ProposeRule)
blocked -> abandoned (block resolved with Abandon)
proposed -> promoted (human approves proposal + dispatch UI copies it over)
proposed -> building (human rejects proposal; designer tries again)
```

State transitions are recorded as updates on the `targets` row
plus an append to the relevant satellite table (`attempts`,
`proposals`, `blocks`). Designer holds no in-process state the
journal lacks; a restart re-reads the journal and resumes.

## Key invariants

- **Designer never writes outside `data/designer/`.** Any path
  starting with `data/recipes/`, `target/`, or any Rust source
  tree is off limits at the syscall level (enforced via Linux
  landlock when run under a sandbox, and asserted in every
  file-writing helper).
- **Designer never runs `git`.** No `Command::new("git")` calls;
  the binary is not on the PATH inside designer's process.
- **Decisions are durable in the journal.** Designer's wakeup
  channel (signal/UDS) is an optimization for low-latency
  pickup; a missed signal is harmless because the loop polls.
- **The journal is append-mostly.** Negative attempts are never
  deleted. State transitions are field updates, not row deletes.
- **Reproducibility extends through designer.** A given
  attempt's recipe + the dispatcher's repro-gate verdict
  together fully describe the build; replaying an attempt
  later (via `attempt_replay`) must produce byte-identical
  output.

## Test requirements

Designer is a complex stateful component; per
[`design/testing.md`](../design/testing.md) the class is
"orchestration" and the coverage gate is >=90% effective:

- **Unit tests** -- every state-machine transition, every journal
  query, every rule-application outcome path, every MCP tool
  response shape.
- **Integration tests** -- end-to-end "submit a closure with
  three synthetic recipes, watch them flow through pending ->
  building -> proposed -> promoted" against a real dispatcher
  + a stub stage repo.
- **Replay determinism** -- a journal snapshot replays into the
  same state regardless of timing.
- **MCP contract tests** -- the documented tool surface is
  exercised by an in-process MCP client; every tool name,
  argument shape, and return shape is asserted.
- **Crash tolerance** -- killing designer mid-attempt does not
  corrupt the journal; restart resumes cleanly.
- **Block-and-resolve flow** -- a synthetic novel failure
  creates a block, an MCP `block_resolve(Retry)` wakes
  designer, the target progresses.

## Acceptance criteria for MVP

A first MVP slice that proves the architecture without trying
to be production:

- [ ] `designer` crate + `designer-mcp` binary compile and ship a
      basic CLI: `designer init`, `designer run`, `designer-mcp serve`.
- [ ] One closure (`stage1-core`, a curated 20-package set) can be
      submitted and worked through to completion (every target
      ends in `proposed` or `blocked`, no panics, no journal
      corruption).
- [ ] MCP tool surface implemented for `read` + `decide` (control
      + audit can come later).
- [ ] Designer hits the autonomy invariants: no writes outside
      `data/designer/`, no git calls.
- [ ] Tier 2 promotion: dispatch-UI's `proposal_decide(Approve)`
      surface lands as a separate dispatch-CLI subcommand
      (`dispatch promote <proposal-id>`), and produces the
      mechanical copy + `git add`. Commit is operator-driven.
- [ ] Coverage >=90%.

Post-MVP slices:

- Parallel closure execution (multiple closures in flight).
- Multi-target parallelism within one closure (bounded by
  dispatcher worker pool).
- Knowledge-base auto-graduation (candidate -> proposal after N
  successes).
- Designer-side dependency inference (parse `configure --help`,
  `pkg-config --print-requires`, etc) to skip the "human
  confirms initial build_deps" step on common build systems.
- Rust-change-needed assists: when designer detects that a
  block's resolution would benefit from a specific probe
  extension, it writes a draft probe-extension proposal as
  prose context in the block's `detail` (not as code).

## Out of scope (v0)

- **Designer writing Rust code.** Probe / autobuilder / sandbox
  extensions are always human-authored. Designer surfaces
  prose context in a block; the human (with or without a
  Claude session) does the actual edit + commit.
- **Designer running `git`.** Promotion goes through the
  dispatch UI. Even mechanical `git add` is dispatch's job,
  not designer's.
- **Designer making security-relevant decisions.** Trust roots,
  signing key access, TUF metadata authoring -- not designer's
  concern. The candidates designer produces feed through the
  same signing + verification pipeline as human-authored
  recipes.
- **Cross-machine parallelism.** A single designer process on a
  single host is fine for v0. Sharding across machines is a
  post-MVP question if scale demands it.
- **Web UI.** dispatch CLI is enough; a future web UI consumes
  the same MCP surface.

## Phase exits (mirror STATUS.toml)

- **design -> scaffolded** (~1 week): crate skeleton + `STATUS.toml`
  + this doc + journal schema migrations land; `designer init`
  creates `data/designer/` layout; `cargo build` green.
- **scaffolded -> implementing** (~4 weeks): the autonomous design
  loop runs end-to-end against synthetic recipes; one real
  closure can submit; MCP `read`-class tools work.
- **implementing -> mvp** (~8-10 weeks): the acceptance criteria
  above are met; coverage gate green; first real closure
  (`stage1-core`) drives a stage1 build out via designer-
  proposed recipes that a human promotes.
- **mvp -> stable**: open-ended; depends on the autonomy
  slider's empirical behavior across many closures.
