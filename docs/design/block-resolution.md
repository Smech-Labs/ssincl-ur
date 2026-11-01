# Block resolution -- agent-assisted and manual

When the designer cannot make progress on a target on its own, it
parks an open `block` row in the journal, tagged by `kind`. A block is
a question the system is asking a human: "I need an upstream URL," "I
hit a build failure I have not seen before," "this needs a code change
I cannot make." The set of open blocks is the work queue for everything
that cannot be resolved automatically.

This doc owns how that queue gets drained. Two design rules drive it:

1. **One core operation, two front doors.** Every block kind resolves
   through a single underlying operation that mutates the journal and
   the recipe tree. Both the agent path (a headless agent run) and the
   human path (a dispatch-web form) call *that same operation*. They
   never reimplement it. A block resolved by hand and a block resolved
   by an agent produce byte-identical artifacts; only the recorded
   actor differs.
2. **Manual parity is mandatory, not a fallback.** For every block kind
   the agent can resolve, dispatch-web MUST provide a full UI that lets
   a normal operator do the exact same work by hand. If a form cannot
   do what the headless prompt does, the abstraction is wrong and the
   operation needs refactoring, not a second code path.

The agent loop is an accelerator over a system that is fully operable
by a human. It is never the only way to resolve a block.

## The block-kind taxonomy

| kind | nature | agent handler (model tier) | human UI | core operation |
|---|---|---|---|---|
| `upstream_url_missing` | mechanical: find tarball + signature | upstream-resolver (mid) | upstream form | `seed_attach_upstream` |
| `novel_failure` | build broke in a new way | build-debug (top) | package editor | recipe.toml + patch mutation |
| `rust_change_needed` | a component needs a code change | none -- surfaced to maintainer | surfaced in UI | (human session) |
| `budget_exhausted` | attempts ran out | decision (mid) | retry/abandon controls | target state transition |

A tier names how capable a model the kind needs, not a product: each
box maps `mid` and `top` to whatever models its agent command can
reach.

New kinds (package testing, license review) slot in as new rows in
this table: a core operation, an agent handler with a model tier, and a
human UI. There is no per-kind loop -- there is one queue and one
router keyed on `kind`.

`rust_change_needed` is deliberately never auto-handled. A code change
to a workspace component is maintainer work; the agent loop only
surfaces it.

## Queue hygiene

A block is live only while it is what holds its target: the target is
`blocked` and its `blocked_on` names that block. Only `open_block` puts a
target into `blocked`, and it points `blocked_on` at the block it just
opened, so everything else is a block the target has already moved past:
a later attempt passed, the target was re-filed, retried, promoted or
abandoned, or a newer failure superseded it.

Nor does a block in a closure that went terminal: abandoning or
completing a closure leaves its targets where they were, so a blocked
member of an abandoned closure stays `blocked` for good.

Such a block carries no question any more. Once per runner tick designer
withdraws every open target-level block that is not its target's current
`blocked_on`, or whose closure is `abandoned` or `completed`
(`state = withdrawn`, `resolved_by = designer`, the resolution naming the
closure state, the target's state or the superseding block). A paused
closure keeps its blocks. The
open-block set is then exactly the targets that are stuck, which is what
any picker -- a human reading `#/designer` or the supervisor below --
should see. Closure-level blocks (no `target_id`) are not touched.

## The supervisor loop

A long-lived supervisor owns cadence and picking. It lives in
dispatch-web (the service already running on each deployment box, and
the natural place to surface queue + spend in the existing
`#/designer` view). It does not need an operator terminal open.

The supervisor is deterministic Rust. The judgment work -- finding a
URL, debugging a failure -- is delegated to a headless agent run. The
split:

- **Rust picks and gates.** Query open blocks, pick one (see Picking
  order below), enforce strictly-serial (one block in flight,
  globally). For build-heavy kinds run a resource preflight (`df` on
  the work dir, `free`) and defer if over threshold. Accumulate spend.
- **One headless agent run handles exactly one block.** The supervisor
  spawns one run of the box's agent command per pick, passing a single
  block id and its context. The run connects inbound to `designer-mcp`, does the one
  task, exits. One-shot per task, no session resume -- blocks are
  independent and serial.

Moving the picking into Rust is what enforces one-at-a-time. An agent
told to "resolve the open blocks" drains the whole queue in a pass;
that waste is a picking problem, not a prompt problem, so picking does
not belong in the prompt.

### Picking order

Strict dependency ordering is not obviously right, and both extremes
starve. Depth-first (deepest `topo_rank` first) keeps discovering new
requirements below and never surfaces back up. Depth-last (shallowest
first) hits a package explosion and never returns to where it was. We
do not have a principled answer yet.

For now the picker is **round-robin** across open blocks: rotate the
cursor so each pick advances to a different target than the last,
rather than draining one branch. This keeps breadth and prevents a
single branch from monopolizing the serial slot. The human guides it:
the operator can pin a block as next-up in the UI, which the picker
honors before resuming the rotation.

`topo_rank` is recorded and surfaced as advisory (the runner already
sorts ready builds by it), so the operator can use depth to guide, but
it is not the strict sort key. The planner does not populate it yet --
every seed is flat at `topo_rank = 0` -- which is a second reason not
to lean on it as the primary key today. The real policy waits for data
on how the queue actually behaves.

### Spawn shape

The agent is whatever CLI the box runs; the supervisor holds a per-box
command template and fills in the prompt, the model for the kind's
tier and the MCP config. Whatever the harness, the run must be:

- **one-shot and unattended**: the prompt in, one task, exit; no
  session to resume, no question back to a terminal;
- **scoped to its servers**: designer-mcp (plus upstream-resolver-mcp
  for `upstream_url_missing`) on the box's `submitter` token, and no
  other MCP server the box happens to have configured;
- **scoped in tools**: those servers, a shell, file reads, web fetch
  and search; nothing else pre-approved, and never the harness's
  skip-all-permissions mode;
- **inside the memory cap** below.

With the Claude CLI, for example:

```
systemd-run --user --scope -p MemoryMax=<box cap> -- \
  claude -p "<one block: id, kind, target, context>" \
    --output-format json \          # result, session_id, total_cost_usd, per-model cost
    --model <the tier's model> \    # per the routing table
    --mcp-config <box>/.mcp.json \
    --strict-mcp-config \            # only designer-mcp; ignore whatever else is on the box
    --allowedTools "mcp__designer-mcp__*,Bash,Read,WebFetch,WebSearch" \
    --permission-mode dontAsk        # unattended, scoped -- never --dangerously-skip-permissions
```

The spawn is wrapped in a `systemd-run --user --scope` with a
`MemoryMax` cap from the first implementation, not as a later
hardening. The cap is per-box config (same place as the preflight
headroom). This bounds a runaway build or test at the cgroup level --
the same fix already used to keep cargo-mutants from ballooning to
~21 GB and OOMing the box -- and gives clean per-run resource
accounting and a hard kill ceiling.

opencode and other agent CLIs with a non-interactive mode fit the same
template; the shipped `designer/contrib/agents/opencode.json` already
carries the servers and permissions such a run needs.

Shelling out to an agent CLI is deliberate: it keeps the agent talking
to the system inbound through MCP. dispatch-web never calls a model API
or reimplements a tool loop, so it does not introduce the outbound-model
inversion ruled out for the designer.

The agent CLI and its credentials must be present on the deployment
box; the run executes there against that box's journal.

### Resource gating

Thresholds are per-box config, expressed as minimum free headroom
(e.g. ">= 10 GB free on the work dir, >= 4 GB RAM"), never absolute
constants -- the boxes differ in disk and memory and a single constant
is wrong on all but one.

The preflight gates only the build-heavy kinds. `upstream_url_missing`
is disk-cheap and keeps flowing during disk pressure, so the queue
drains the cheap work while space is freed. On breach for a build-heavy
pick: defer it, run work-dir GC (`pkg-gc` / `clean-work`), retry; if
still over after GC, raise a maintainer-facing block (an environment
problem, not a recipe fault -- a full work dir must not poison a
recipe). Defer-and-remediate, never refuse the target outright. The
`systemd-run` memory cap on the spawn (above) is the complementary
RAM-side bound.

### Budget accounting

The supervisor writes per-run spend (kind, model, cost, wall time) to
the journal, cost taken from the run's output where the harness reports
one (the Claude CLI's JSON carries `total_cost_usd` and a per-model
breakdown) and left empty where it does not. That gives per-kind, per-model spend immediately.
Budget caps are asserted against the accumulator later; the schema for
the cap policy is deferred until there is real spend data to size it.

## Manual UIs

### Upstream form (`upstream_url_missing`)

A thin shell over the existing `add-seed --from-url` path, which
already fetches, verifies, writes the stub, and attaches the upstream.
The form collects URL, version, and the remaining required fields, with
a tarball-upload variant (store, hash, write stub) for sources not
reachable by URL.

Per the trust-per-recipe model there is no central keyring: the
signature and pubkey are part of the recipe directory, so the form must
collect them too (fields or upload), not assume a fallback.

### Package editor (`novel_failure`)

The hard requirement, and the thing that makes manual iteration through
build failures possible. Two halves:

**TOML editing.** Edit `recipe.toml` and the other recipe TOMLs in the
browser, validated through pkg-format so a recipe that will not parse
cannot be saved.

**Virtual-patch editor.** The source tarball is content-addressed in
the cache. The editor unpacks it virtually: a file tree plus an
in-browser editor. The tarball is never mutated.

The operator flow is quilt-shaped:

1. Choose a file, edit it, **stash** the edit. Choose more files, edit,
   stash into the same stash. The stash is the accumulating overlay --
   one logical change spanning however many files.
2. Choose **finalize/emit patch**. The operator is asked for a patch
   title and message, and names the patch file (designer/dispatch-web
   may suggest a name, but the operator's name wins).
3. The patch is generated from the stash diff, **tested** (it must
   apply cleanly against the pristine source -- a build-test is the
   separate scratch-build step below), and inserted into the recipe's
   patches dir and series in the correct position.

Successive finalized patches stack in series order. Example: edit a
Makefile to replace `PREFIX=/usr/local` with `PREFIX=$(DESTDIR)`, stash
it, finalize as `makefile-destdir.patch` with a title and message, and
the patch is authored, apply-tested, and added to the series.

**The overlay is a designer candidate.** This is the manual-parity
contract for `novel_failure`: the agent's path produces a candidate and
scratch-builds it, so the hand-edited overlay must be the same
candidate, built the same way, gated the same way. It is server-side
and journal-tracked (so it survives a reload and the long build cycle),
and -- critically -- it stays in candidate scope across iterations so a
human and an agent can hand it back and forth: a human edits and builds,
reads the next failure, and can then let an agent take the next
iteration on that same candidate (or the reverse). The candidate is the
shared unit of work; who advances it next is interchangeable.

Two constraints that will silently break things if ignored:

1. **Reproducibility.** The generated diff must use normalized headers
   -- stable `a/`...`b/` paths, no timestamps, fixed strip level -- or
   the recipe stops being byte-reproducible and trips the repro gate.
   The patch artifact must be as deterministic as the tarball it
   patches.
2. **Format contract with autobuilder-patch.** The diff the browser
   emits must match the exact format and strip level the build pipeline
   applies at build time. The generator and the applier have to agree,
   or a patch that applies cleanly in the UI fails in the build.

## Staging

The package editor is a major frontend lift, comparable to
`manifest-diff-ui`, and reaches across lanes (dispatch-web front and
back, the cache for tarball contents, autobuilder-patch's patch
contract, pkg-format for validation). It ships in stages, each
independently useful:

1. **Upstream form** -- manual parity for `upstream_url_missing`.
2. **Supervisor loop** -- agent path for `upstream_url_missing`, with
   budget accounting and the Rust picker.
3. **recipe.toml editor** -- TOML editing for `novel_failure`, the easy
   half of the package editor.
4. **Virtual-patch editor** -- the hard half; in-browser patch
   authoring against tarball contents.
5. **build-debug agent** -- agent path for `novel_failure`.

Manual parity for a kind lands before or with its agent path, never
after. The human must be able to do the work by hand first.

Until stages 2 and 5 exist, the agent path for `novel_failure` and
`budget_exhausted` is operator-driven: the `designer-failure-triage`
skill in the designer agent kit. An agent session (by hand, or on a
schedule) lists the live blocks, sorts them by cause, and hands each
fixable one to an agent of its own that files the fix into a closure of its own
through the ordinary candidate path. It files and builds but never
approves, and it leaves watcher tracks, closures it does not own and
promotion to the maintainer. It uses no mechanism the supervisor would
not; the supervisor replaces the session, not the work.

## Open questions

- Picking-order policy. Round-robin plus human pinning is the interim;
  the principled policy is unresolved because both depth-first and
  depth-last starve. Revisit with data on how the queue actually
  behaves, and settle how human guidance is expressed beyond a simple
  next-up pin. The pin itself is a transient picker hint for now (not a
  durable per-block priority field).
- Whether `tested` at finalize should ever be more than apply-clean
  against pristine source -- e.g. an optional fast build-check before
  insertion, distinct from the full candidate scratch build.
  Apply-clean is the answer for now.

Settled in the sections above: patch granularity (quilt-style stash ->
finalize, operator-named), overlay persistence (server-side designer
candidate), the `systemd-run` memory cap on every spawn, and the
resource-gating policy (per-box headroom, build-heavy only,
defer-and-remediate).

## See also

- [`orchestration.md`](orchestration.md) -- dispatcher and the build pipeline.
- [`recipes.md`](recipes.md) -- recipe.toml, registry shape.
- [`autobuilder.md`](autobuilder.md) -- source fetch, patch staging, the patch applier.
- [`rbac.md`](rbac.md) -- actor stamping and operator roles.
- [`trust.md`](trust.md) -- per-recipe signatures, no central keyring.
- [`../components/dispatch-web.md`](../components/dispatch-web.md) -- the web component.
- [`../components/designer.md`](../components/designer.md) -- the journal, blocks, MCP surface.
