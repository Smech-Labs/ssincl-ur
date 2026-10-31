# pkg verbosity contract (`-v` / `-vv` / `-vvv`)

What each level means, what every command emits at it, and how to decide the
level for a new line. Companion to [`JSON.md`](JSON.md): that one is the
machine-facing stdout contract, this one is the human-facing stderr contract.

## The three tiers

Verbosity answers three different questions. Each level answers one, and only
one -- if you cannot say which question a new line answers, it does not have a
level yet.

| Level | Question | Volume | Rule of thumb |
|---|---|---|---|
| `-v` (1) | Where did the time go, and how big was the work? | O(phases) | One line per phase, with its duration and the counts it produced. |
| `-vv` (2) | What is it doing *right now*? | O(repos + goals + phases) | The same phases announced as they start, plus per-repo / per-package step detail. |
| `-vvv` (3) | Which exact items? | Unbounded | One line per manifest, goal, closure member, blob, file, URL. |

Levels are **cumulative**: `-vvv` prints the `-v` and `-vv` lines too. A `-vvv`
run of a whole-repo command is thousands of lines, and that is the intent --
too much beats too little at the level you only reach when something is wrong.

## Invariants

- **stderr only.** stdout carries results, so `--json | jq` works at any level.
- **Byte counts are magnitudes.** `152.4 MiB`, not `159771259`, everywhere an
  operator reads a size. From `-vv` up the exact count rides along
  (`152.4 MiB (159771259 bytes)`), that being the tier where a number is being
  reconciled against something else rather than merely read. Format sizes with
  `units::bytes`, never `{}` on a `u64` of bytes.
- **Timestamped from process start**: `[  4.305s] `. The numbers read as a
  timeline, not as isolated durations.
- **Never affects behavior**: no exit code, stdout byte, or JSON field changes
  with the level. Verbosity is observation, never control flow.
- **`-vvvv` and beyond behave as `-vvv`.** The count is not clamped on the way
  in (`enabled(at)` is `level >= at`), so a fourth `v` is harmless, not an
  error.
- **Silence at `-v` is a bug.** Every command emits at least one line at `-v`,
  including the ones that decline to act: an early return owes an explanation
  ("no selection roots -- nothing to converge against"), because an operator
  reading silence concludes the flag is broken, not that the command declined.
- **Cost when disabled is an atomic load.** `log`/`phase` check the level
  before formatting, so per-item call sites are free in the default run. Do not
  hoist an expensive `format!` above the call to "help".

## Writing new instrumentation

Use `verbose::phase(label)` for anything that takes measurable time:

```rust
let p = verbose::phase(format!("expand {} spec(s)", specs.len()));
let goals = expand_goals(...)?;
p.done_with(format!("{} goal(s)", goals.len()));
```

That single construct produces the `-vv` announcement (`-> expand 1 spec(s)`)
and the `-v` outcome (`expand 1 spec(s) (0.000s): 1 goal(s)`). Getting both
tiers from one call site is the point: the levels stay consistent by
construction instead of by each author's judgement. A phase dropped without
`done`/`done_with` reports itself as `abandoned` with the elapsed time -- an
error path bailed mid-phase, which is exactly when knowing how far it got
matters.

Use `verbose::log(3, ...)` for per-item lines. Use `verbose::log(2, ...)` for
per-step detail inside a phase (per-repo, per-package). Use `verbose::log(1,
...)` directly only for an outcome with no duration worth reporting (a result
count, a declined early return).

Naming: phase labels are lowercase verb phrases (`resolve + plan`, `apply`,
`materialize`, `scan file lists`). Per-item lines lead with a stable keyword
(`goal:`, `closure +`, `read`, `blob`, `fetch`, `keep`) so `-vvv` output greps
cleanly.

## Progress vs verbosity

The progress line (`common::progress`) is a different thing from a verbosity
tier and is not gated on one. Verbosity answers "what did it do"; progress
answers "is it still going", which is a question the default run has to be able
to answer too -- a silent five-minute metadata walk reads as a hang at every
level, `-v` included.

It shares stderr with this contract, so the two have to stay out of each
other's way. `verbose::log` calls `progress::clear` before it writes, which is
what keeps a `-vvv` waterfall from landing on top of a half-drawn bar. Anything
else that writes to stderr while a fetch is in flight owes the same call.

Progress is drawn only when stderr is a terminal and `--json` was not given,
and `--no-progress` turns it off outright.

The commands that open with a metadata walk (`install`, `remove`,
`autoremove`, `upgrade`, `check-update`, `stage-update`) first print
`pkg-<version> starting, fetching <repos>`. Where progress is drawn its dots
animate until the first thing the command writes, on either stream, takes the
line down; so every write those commands can make before their first progress
line calls `progress::clear` first. Elsewhere it is one plain line ending in
`...`, and under `--json` it is not printed at all. Never `compose`: the
spinner is a thread, and `CLONE_NEWUSER` refuses a multi-threaded process.

## Per-command map

Phases in order. Every command also inherits the index phase from the shared
seam when it builds one.

| Command | `-v` phases | `-vv` adds | `-vvv` adds |
|---|---|---|---|
| *(shared)* index build | `repo <name> (local <dir>)` / `repo <url>`, with ids + manifest counts; `target cache: pruned N` when a sweep ran | phase announcements; per-repo manifest counts + size; `targets <repo>: N of M from cache, K fetched` for a remote repo | every manifest read, with bytes and parse time |
| *(shared)* pin chain | `consumes <name>` (attested edge count and where the pin file came from), `pins <name>` (pin count and source); both tag `[Cache]` vs `[Network]`, and a `[Network]` on either means the repo rolled and the full TUF chain was re-walked | -- | -- |
| *(shared)* chain | `chain: A -> B`, `index: N ids visible, M shadowed` | -- | -- |
| *(shared)* network (every HTTP request) | -- | -- | `net:` lines: the route each repo base resolved to (`direct`, `direct (no_proxy)`, or `via proxy <url> (<where it came from>)`); each address ureq tries (`connecting to <host:port> at <addr>`), so a fallback from one address to the next shows up as a gap in the timeline; each request and response status; each retry with its error and delay; a fail-fast repo giving up on first contact |
| *(shared)* teardown (every command) | `metadata cache: pruned N expired entry(s), <bytes>` when a sweep ran | -- | -- |
| *(shared)* triggers (after any transaction) | `triggers: N ran, M failed` + one `ok`/verdict line per trigger | the command each fired (`$ ...`) | each trigger's captured stdout/stderr. Failures always surface as a warning even at `-v0`. |
| `install` | expand specs, resolve + plan, apply | announcements | each goal, each closure member, each fetch, each blob opened |
| `remove` | reverse-dep closure (`--cascade`), index, resolve + plan, apply | announcements | each goal, each closure member |
| `autoremove` | expand roots, orphan sweep, index, resolve + plan, apply | announcements | each kept name, each goal, each closure member |
| `upgrade` | goals, resolve + plan, closure counts | announcements | closure members |
| `upgrade --to` | `locate N entr(ies) by digest` (current vs to look up), `history of N name(s)` when any were not current, goals, resolve + plan, closure counts, `check N untouched package(s)` | announcements | closure members |
| `compose` (all four backends) | expand specs, resolve closure, `prefetch N payload(s), K stream(s)` (absent when every payload is already in `<state-root>/cache/blobs`), materialize; `check <device>` (size) and the publish phase (`qcow2`/`raw`) for the disk backend | announcements | each goal, each closure member, each blob fetched by the prefetch, then one blob line per payload opened by materialize (`<- staged` for a cached one) |
| `bundle create` | index, expand specs, resolve closure, collect payloads | announcements | each bundled package |
| `bundle install` | read bundle (manifest + payload counts), verify manifests, goals, resolve + plan, apply | announcements | each manifest verified, each closure member, each blob served from the bundle |
| `offline export-pins` | package + subpkg counts written | -- | -- |
| `offline bundle-create` | converge N names, resolve closure, delta name/subpkg counts, collect payloads | announcements | each bundled package |
| `offline upgrade` | manifest + blob counts read, verify count, how many installed subpkgs the bundle speaks for, goals, resolve + plan | announcements | closure members, each blob served from the bundle |
| `search` | index, scan file lists (`--file`), hit counts; `scan installed set` in place of all of it under `--installed` | installed-vs-repo file hit split | every manifest read |
| `list` / `list-sets` | index, row/set counts, rows explained by selection roots | -- | per-root member counts and dependency-package counts, present/total |
| `query` / `info` | match counts, file counts | -- | each matching subpkg |
| `license` | subject and subpackage counts | -- | -- |
| `sbom` | component count | -- | -- |
| `verify` | verify N subpkgs: files checked + failed | per-subpkg file counts | every file, `ok`/`FAIL` |
| `repair` | scan for drift, restore | per-subpkg drift + restore counts | every drifted path |
| `set show` | direct member count | -- | -- |
| `repo add` | fetch anchor (bytes), verify metadata chain against it (manifest count), what was written | announcements | -- |
| `repo remove` | the drop-in removed | -- | -- |
| `repo enable` / `repo disable` | the drop-in flipped, or "already enabled/disabled" | -- | -- |
| `repo list` | repo count, or "no configured repos" | -- | -- |
| `provenance verify` | `provenance cache: dropped N file(s) (size)` when the `--cache-size` trim removed any | record signed, N pinned inputs checked | each input, each `GET <url>` |
| `provenance download-sources` | `provenance cache: dropped N file(s) (size)` when the `--cache-size` trim removed any | -- | each `GET` of a cache miss |
| `provenance rebuild` | `provenance cache: dropped N file(s) (size)` when the `--cache-size` trim removed any | sysroot floor + overlay counts, per-input cached/fetched | floor/overlay pass headers, each `sysroot +=` input, each `GET` of a cache miss |
| `build` | key + scratch path, detect probe (winner), resolve buildroot (goal + package counts), trust key counts, compose sysroot, publish (subpackage count); `download cache: dropped N entries (size)` when the `--cache-size` trim removed any | announcements | each buildroot closure member, each blob opened (`<- build-cache` for a cached one) |
| `keygen` | -- | -- | -- |
| `triggers run` | `run N rule(s): ran, failed` + one line per trigger | the command each rule runs (`$ ...`) | each trigger's captured stdout/stderr |

## Known gaps

- **Inside `apply`.** `pkg-install` extracts payloads and runs triggers behind
  one call, so `-v` times the whole apply and `-vvv` sees only the blobs the
  CLI's own `PayloadStore` opens. Per-file extraction progress needs a progress
  hook in `pkg-install` -- a cross-component change, not a pkg-cli one.
- **Progress has no per-item totals outside a plan.** The payload meter learns
  how many payloads and how big they are from the plan the command registered
  (`progress::expect_fetches` / `expect_closure`); a fetch through a path that
  registers nothing still reports its own bytes and rate, but cannot say which
  of how many it is.
- **`provenance`'s `-v` tier is only the cache trim.** Its other lines are all
  2 and 3; the outcome tier was never filled in. It predates this contract and
  is otherwise well-behaved, so it is left as-is rather than churned.
- **No per-phase memory or I/O accounting.** Durations and counts only.
