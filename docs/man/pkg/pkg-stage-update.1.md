% PKG-STAGE-UPDATE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-stage-update - pre-download the payloads an upgrade would install

# SYNOPSIS

`pkg stage-update` [*options*] [*name*...]

`pkg stage-update --prune`

# DESCRIPTION

Fetches the payloads pkg-upgrade(1) would install and leaves them in the local
cache. Nothing is unpacked and nothing about the running system changes; the
later upgrade then applies from disk, quickly and without the network.

This is the counterpart to pkg-check-update(1), and deliberately a separate
verb. Asking whether updates exist is cheap, read-only and unprivileged;
pulling them is none of those. One verb doing both would mean a timer quietly
consuming disk and bandwidth on a metered link, so the operator opts into the
expensive half explicitly.

Without *name*s the whole upgrade plan is staged. Naming packages limits
staging to them.

Blobs land in the shared content-addressed cache under
*\<state-root>/cache/blobs*, in the canonical repository layout, which the
payload store consults ahead of the network. Staged bytes are still verified
against the manifest digest at extraction time like any other payload; nothing
here is trusted for having been downloaded earlier.

# WHAT IS INCREMENTAL AND WHAT IS NOT

Staging is keyed on the payload digest, so a second run re-fetches only what
actually changed: a repository that rolled one package of fifty costs one blob,
not fifty.

The *plan* is not incremental. Payload digests live in the manifests, so every
run pays a full index build -- against a remote chain that is one request per
manifest, which dwarfs the blob saving whenever few packages moved. Run
pkg-check-update(1), which is cheap, to decide whether running this at all is
worth it.

There is no resume within a blob. A partial download is not trustworthy -- the
digest is a property of the whole payload, not of a prefix -- so each blob is
streamed to a temporary file and moved into place by a single rename, complete
or not at all. An interrupted run therefore restarts one payload; whole blobs
already staged are kept, so the granularity of a retry is one payload rather
than the whole plan.

# WHEN A STAGED BLOB IS REUSED

Presence alone is not enough. A staged file damaged after the fact -- truncated
by a full disk, corrupted on the media, edited by hand -- would otherwise count
as done, this command would report success, and the failure would surface much
later as a digest mismatch during an upgrade's extraction. That is the worst
place to find out, because making that step reliable was the whole point.

Two checks rather than one:

- Every blob is hashed as it is written, and a mismatch lands nothing. The cache
  never contains bytes that were wrong on arrival -- including when staging from
  a local repository directory, which does no verification of its own.

- A blob already on disk is checked for later damage before being reused: its
  size by default, which catches truncation for free, or a full re-hash under
  `--verify`.

A manifest declaring no size leaves nothing cheap to compare, so presence is
all there is for it unless `--verify` is given.

# BOUNDING THE CACHE

Staging pins bytes for a plan that may never be applied: the repository rolls
on, and what was staged is suddenly for an N-V-R nothing points at. `--prune`
is the answer -- it drops every staged blob the current plan does not name,
then exits without fetching. Without a periodic prune the cache grows without
limit, which is why this is a flag rather than an implicit eviction policy that
would have to guess at a disk budget.

A successful pkg-upgrade(1) already drops the staged copies it consumed, since
an extracted payload's staged copy is the same bytes stored twice. Its
`--keep-staged` retains them instead. Prune covers what an upgrade never
consumed.

Only 64-character hexadecimal blob names under *cache/blobs/data* are
considered, so a stray file under the cache is never swept up.

# OPTIONS

`--dry-run`
:   Report what would be downloaded, and how much, without fetching anything.

`--prune`
:   Delete staged payloads no current plan needs, then exit. Stages nothing.
    Always measured against the whole upgrade, so it takes no package names.
    With `--dry-run`, reports what would be deleted and deletes nothing. Also
    removes the *\<sha>.tmp.\<pid>* file an interrupted download left, once it
    is an hour old.

`--verify`
:   Re-hash every already-staged payload instead of trusting its size. Catches
    a same-size corruption a size check cannot, at the cost of reading
    everything staged.

`--provisional`
:   Stage the plan that converges onto the staged provisional pins
    (*metadata/provisional_pins.json*) instead of the blessed ones
    (*metadata/pins.json*). See pkg-chain(7).

All global options apply; see pkg(1).

# OUTPUT

    staged 9 of 94 package(s), 152.4 MiB

The second number is the whole plan; the first is what was actually fetched, so
a second run that re-stages one payload of fifty counts to one.

Nothing to do:

    nothing to stage (94 package(s) already present)

Under `--dry-run`:

    would stage 9 of 94 package(s), 152.4 MiB

Under `--prune`:

    pruned 12 staged package(s), freed 384.1 MiB

    nothing to prune

# JSON

Staging, and `--dry-run`:

    {
      "ok": true,
      "dry_run": false,
      "blobs_total": 94,
      "blobs": 9,
      "bytes": 159771259
    }

`--prune`:

    { "ok": true, "dry_run": false, "pruned": 12, "bytes_freed": 402692506 }

`bytes` counts only what was fetched, or would be. JSON always carries the
exact byte count; the human line prints a magnitude.

# EXAMPLES

## Pull now, apply later

    pkg stage-update
    pkg upgrade

## Only when there is something to pull

    pkg check-update && exit 0
    pkg stage-update

`check-update` exits 100 when updates exist, so the `&&` short-circuits the
cheap way round.

## How much would this cost

    pkg stage-update --dry-run

## Staging one package

    pkg stage-update openssl
    pkg stage-update kernel kernel/mod

## Overnight, applied in a window

    pkg --yes stage-update
    pkg --yes upgrade

The staging half needs the network; the upgrade half does not.

## Reclaiming what the repository moved past

    pkg stage-update --prune
    pkg --json stage-update --prune | jq '.bytes_freed'

## Checking staged bytes are still good

    pkg stage-update --verify --dry-run

Reports as needing a re-fetch anything whose digest no longer matches, without
fetching it.

## Testing a staged promotion

    pkg stage-update --provisional --dry-run
    pkg stage-update --provisional
    pkg upgrade --provisional

## Keeping the staged copies after applying

    pkg stage-update
    pkg upgrade --keep-staged

## Scripting

    pkg --json stage-update --dry-run | jq '.bytes'
    pkg --json --yes stage-update | jq '.blobs'

## Watching it work

    pkg -v stage-update
    pkg -vvv stage-update 2>&1 | grep restaging

The `-v` line accounts for the plan:

    stage: 94 package(s) in plan, 85 already staged, 9 to fetch

`-vv` names each blob it decided to re-stage and why:

    restaging 9c8084eb4024: staged 4096 bytes, manifest declares 92815360
    restaging 543df49455f6: digest mismatch

# FILES

*\<state-root>/cache/blobs/data/\<xx>/\<yy>/\<sha256>*
:   Staged payloads, in the canonical content-addressed repository layout. See
    pkg-state(5) and pkg-repository-layout(7).

# CONFIRMATION

This command never prompts, at any `confirm` level. It installs nothing and
removes nothing the system is using: what it writes is cache, and what
`--prune` deletes is cache the current plan does not name, re-fetchable at any
time. The global `--yes` is accepted and has no effect here. See pkg.toml(5).

# EXIT STATUS

0 on success, including the nothing-to-stage and nothing-to-prune cases. 1 on
any failure: an unresolvable plan, an unreachable repository, a payload whose
digest does not match on arrival, or a write error.

Note that this command does *not* use pkg-check-update(1)'s exit-code
convention. Nothing to stage is success, not a distinct code.

# SEE ALSO

pkg(1), pkg-check-update(1), pkg-upgrade(1), pkg-offline(1), pkg-verify(1),
pkg.toml(5), pkg-state(5), pkg-chain(7), pkg-repository-layout(7)

*docs/design/repo.md*, *docs/design/staged-promotion.md*, *pkg-cli/JSON.md*,
*pkg-cli/VERBOSITY.md*
