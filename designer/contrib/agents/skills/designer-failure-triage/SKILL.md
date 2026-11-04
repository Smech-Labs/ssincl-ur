---
name: designer-failure-triage
description: Work the queue of failed designer builds -- find the targets that are actually stuck, sort them by cause, and dispatch one agent per fixable package to file a fix into its own closure. Invoke when builds have failed, for a sweep of the open blocks on http://localhost:8081/#/designer, or to make sure no failure is forgotten. Run it on a schedule to keep sweeping.
---

# Designer failure triage

A failed scratch build opens a block and parks its target. Nothing
fixes it by itself: designer does not rewrite recipes, and a block
nobody reads is a package that silently never updates. This skill is
how failures get read and acted on.

Load `designer-recipe-work` first. Every rule in it applies here and to
every agent you dispatch: your own closures only, never approve, bump
the release when re-filing, ASCII only, never touch
`/var/lib/dispatcher`.

## 1. Find the live failures

Use `journal_query`: `block_list` pages the newest 50 open blocks and
cannot tell a live block from one whose target moved on.
A block is live only while it is what holds its target, in a closure
someone still works:

```sql
SELECT b.id AS block, b.kind, b.summary, b.created_at,
       t.id AS target, t.name, c.name AS closure, c.registry,
       (SELECT a.id FROM attempts a WHERE a.target_id = t.id
        ORDER BY a.created_at DESC LIMIT 1) AS last_attempt
FROM blocks b
JOIN targets t ON t.id = b.target_id
              AND t.state = 'blocked' AND t.blocked_on = b.id
JOIN closures c ON c.id = t.closure_id AND c.state IN ('active', 'paused')
WHERE b.state = 'open'
ORDER BY b.created_at DESC
```

Every other open block is one its target moved past (a later pass, a
re-file, an abandoned closure). Designer withdraws those itself on its
next tick; ignore them.

By `kind`:

- `novel_failure`, `budget_exhausted` -- yours. Continue below.
- `waiting_on_target` -- designer resolves these when the awaited peer
  builds. Report one only if its peer is itself stuck.
- `upstream_url_missing` -- the `upstream-resolver` agent's queue.
- `pin_unbackable` -- a build dep is pinned to an N-V-R nothing has built
  and no live member will publish. Not a recipe bug: the pin's owner is
  abandoned, missing, or building something else. Report the pin named in
  the summary; the fix is to build or re-file that N-V-R, not to touch the
  blocked package.
- `rust_change_needed`, `license_unclear`, `malware_unclear`,
  `dep_cycle` -- the maintainer's. List them in the report.

## 2. Skip what is already being fixed

Before reading a single log, drop every target whose package already
has a fix in flight -- a same-name target in another live closure:

```sql
SELECT t.name, c.name AS closure, c.created_by, t.state, t.updated_at
FROM targets t JOIN closures c ON c.id = t.closure_id
WHERE t.name IN (<names from step 1>)
  AND c.state IN ('active', 'paused')
  AND t.state IN ('pending', 'building', 'proposed', 'accepted', 'blocked')
```

A row outside the block's own closure is a fix someone filed. If it is
`proposed` or `accepted`, it waits for promotion; list it under "fix
waiting" and leave it. If it is yours and `blocked`, resume that work
rather than starting over.

Then drop what is already fixed. Once a fix is promoted its closure
closes, so the query above no longer shows it -- but the watcher's
target it replaced stays `blocked` on the old failure. Compare each
target's version with what the canonical registry ships
(`/local/search?q=<pkg>&kind=recipe_name`). If canonical already
carries the target's version (at any release) or a newer one, the
target is obsolete: list it under "clear" and do nothing else. Clearing
it matters beyond tidiness: a closure resolves every member to its
newest version, built or not, so an obsolete failed member keeps
starving its siblings until it is abandoned.

## 3. Sort by cause before fixing anything

For each remaining target pull the error in the same turn:
`attempt_log_tail id=<last_attempt> bytes=4000`, more if the tail is
only staging noise. Classify before dispatching. The classes that are
not "fix this recipe" are the ones worth catching early:

- **Collateral.** The target itself is fine; something it builds
  against is not. The tell is a failure outside its own compile --
  `publish: buildroot runtime-requires closure failed ... no installed
  or candidate package provides 'soname:...'`. A closure resolves every
  member to its newest version, built or not, so one member's failed
  bump starves its siblings. Find the member that owns the missing
  provide, fix that one, and report this target as "retry once X
  lands". Do not dispatch for it.
- **One incident.** Many blocks filed within the same few minutes, or
  the same infrastructure error across unrelated packages, is one
  problem. Diagnose once; report it if it is not a recipe problem.
- **The watcher took the wrong series.** A bump across a major version
  that is really another package (`gtksourceview` 4.x jumping to 5.x,
  when `gtksourceview5` is a separate recipe), or a version the
  maintainer deliberately held back (a reverted desktop stack). Compare
  the target's version with the canonical recipe
  (`/local/search?q=<pkg>&kind=recipe_name`) and the upstream row
  (`/local/upstreams?q=<pkg>`). The fix is a watcher track predicate,
  which is durable maintainer input: recommend the predicate with the
  evidence, do not set it, do not file anything.
- **A different product under the same name.** A major version that
  changed what the package is (a rewrite in another language, a
  compiler that moved to a native binary). Establish what the new
  tarball actually contains and who consumes the package; recommend
  holding the old line rather than packaging it.
- **A recipe fix.** A patch that no longer applies, a removed build
  option, a renamed file, a new dependency, a compile error from a
  newer toolchain. This is what you dispatch for.

Report the classes and their counts before dispatching.

## 4. Dispatch one agent per fixable package

Give each fixable package to its own agent: a sub-agent if your
harness has them, run concurrently and in the background where it
can, otherwise a separate one-shot run of your agent CLI with the
prompt below, or the packages one after another in this session. Five
at a time is plenty; build capacity, not agents, is the limit. Put a
family finding in every prompt it applies to, so one discovery is not
paid for five times.

Each prompt carries, self-contained:

- that it must load `designer-recipe-work` first and follow it;
- package, target version, registry, the blocked target id and last
  attempt id, and the error lines you already read;
- your classification and anything you already established;
- its closure: `closure_create name=<account>-<pkg>-<version>-<YYYYMMDD>
  registry=<registry> paused=true`;
- the loop: stage, `recipe_lint` until clean, `candidate_submit`,
  verify the landed files, `closure_resume`, follow the build, iterate
  with a bumped release up to about four cycles, stop at `proposed`;
- that it must not touch the closure the block is in, must not approve,
  and must report: closure, target states, version-release, proposal
  ids, what changed and why with evidence, decisions for the
  maintainer.

An agent that finds the class was wrong (it is really collateral, or
really a series mistake) should stop and say so rather than force a
recipe through.

## 5. Report

End with a short summary, in this order:

1. Live failures found, by class.
2. Fixes filed: closure, package, version-release, proposal ids. Name
   the proposals that must be promoted together (a library bump and
   the headers it needs; a new package and its first consumer).
3. Fixes already waiting on promotion from earlier sweeps.
4. Collateral targets, and what they wait on.
5. Decisions for the maintainer, each with its evidence: obsolete
   watcher targets to clear (and the collateral each one unblocks),
   track predicates to set, packages to hold, maintainer-kind blocks.

## Sweeping on a schedule

Whether a loop in your harness or a timer starting a fresh run, each
sweep starts from step 1; step 2 is what keeps a sweep from re-fixing
what the last one filed. Builds take minutes to hours and
blocks arrive as the watchers file bumps, so an hour between sweeps is
about right. A sweep that finds nothing new reports that in one line.

## Hard rules

- **Decide nothing.** No approvals, no proposal rejections, no
  `target_abandon` or `target_retry` in closures you do not own.
- **Never set a watcher track, disable a watcher row, or edit the
  watch database.** Recommend them.
- **Never file into the closure the block is in.** Watcher and
  maintainer closures are read-only to you; the server returns 403 for
  a reason.
- **Do not re-file a fix that is already in flight** (step 2).
