# Reproducibility testing results

How test hosts rebuild published packages from their provenance records,
and how the outcome gets back to the build host. It is the package-shaped
sibling of [`image-testing.md`](image-testing.md): same transport, same
`tester` credential, same two-step publish, a different subject.

The build gate already proves every package reproduces twice on the farm
([`autobuilder-pipeline.md`](autobuilder-pipeline.md)). This tests the
claim the provenance record makes to everyone else: that anyone, on another
machine, from the signed record alone, gets the same bytes
([`buildroot-attestation.md`](buildroot-attestation.md), "The consumer").
Like image test results, these are **advisory**: recorded and shown, never a
publish, promotion or retention gate.

## Why not an image test

An image test run belongs to an image build, and a run's verdict is that
build's. A rebuild belongs to neither:

- A diverging package says nothing about the image the harness ran it in.
  Filing it there would turn the image's headline red for something the
  image did not do.
- Image results are reaped with their build. A package build outlives every
  image composed from it.
- The packages are sampled. Two runs name different packages, so a check
  row keyed by id compares nothing across runs.

So a result is about a **package build**, identified by its provenance
record.

## What a result is about

- **The build.** The sha256 of its signed provenance record. Every
  subpackage of one build shares that record, so one rebuild answers for
  all of them. The report also carries `name`, `version`, `release` and
  `arch` for display; the dispatcher checks them against the record.
- **The host.** The `sub` of the `tester` token, exactly as for image tests.
- **The environment.** `environment.name` and `profile`, exactly as for
  image tests: what ran the rebuild (`podman` in a `container-base`
  container, a VM, the machine itself).

A build's result on a `(host, environment)` pair is that pair's newest
result for the record. Older ones are history. "Newest" is by when the
dispatcher received the run (its `received_at`, run id breaking a tie),
never by the test host's `finished_at`: one host whose clock runs ahead
would otherwise outrank every later result from every host.
`finished_at` is what the views show.

## Verdicts

| Verdict | Meaning | Whose problem |
|---|---|---|
| `reproduced` | Every output the record attests was rebuilt with the same pkg-meta and payload. | -- |
| `diverged` | The rebuild ran, and an output differs, is missing, is extra, or could not be compared. | The package or the build pipeline. |
| `incomplete` | The record could not be replayed: an input, source, recipe bundle or policy it pins is missing or damaged, or the record itself is refused. | The archive. |
| `error` | The harness could not reach a verdict: the sandbox would not start, the build failed or timed out, the network failed. | The test host, or a replay bug. |

Only `diverged` and `incomplete` are findings about what was published.
`error` is shown apart so an unhealthy host does not read as an unhealthy
archive.

## Passes are recorded

Every result is recorded, `reproduced` included. A pass is one row and
uploads nothing, so a run of ten costs ten rows. Without them "reproduced
on another machine" and "never tried" look the same, and nothing can say
how much of the archive has been independently reproduced. Evidence (the
rebuild log, the divergence) is uploaded only for results that are not
`reproduced`.

## Transport and authentication

As [`image-testing.md`](image-testing.md): dispatch-web proxies
`/api/v1/*` to the dispatcher. Ingest requires the `tester` role, whose
`sub` must be a host name; reads require `viewer`.

## Publishing a run

A **run** is one harness invocation: a sample of package builds rebuilt
one after another. It is published once, after the last rebuild.

1. **`PUT /api/v1/repro-tests/runs/{run_id}`** -- the report below. The
   dispatcher validates it, records the run and one row per result, and
   answers `{run_id, complete, missing, rejected}` with the artifact blobs
   it does not hold. `201` when recorded, `200` when the identical report
   was recorded before, `409` when the id is taken by a different report
   or another host. A result whose record no repo here publishes any more
   (retracted or reaped while the run was out) is not recorded and is
   listed in `rejected` as `{record, name, why}`; the rest of the run is.
   Only when every result is rejected is the report refused, with `422`.
2. **`PUT /api/v1/repro-tests/blobs/{sha256}`** -- one artifact's bytes,
   for each sha in `missing`. The body must hash to the path.

Both are idempotent. On any network failure, repeat both from step 1.

## The report (schema 1)

```json
{
  "schema": 1,
  "run_id": "01M4B0Q8Z5J0V7S9T3K2R1N6PA",
  "started_at": "2026-10-06T10:00:00Z",
  "finished_at": "2026-10-06T10:41:12Z",
  "tool": { "name": "ur-test", "version": "0.1.0",
            "details": { "pkg": "0.0.61", "image": "container-base/01M49X60..." } },
  "environment": {
    "name": "podman",
    "kind": "container",
    "description": "rootless podman, container-base",
    "profile": { "cpu_model": "AMD Ryzen 9 7950X", "host_kernel": "7.2.6" }
  },
  "sample": { "method": "dispatcher", "requested": 10 },
  "results": [
    {
      "record": "<64 hex>",
      "name": "cpio", "version": "2.15", "release": 6, "arch": "x86_64",
      "buildroot_repo": "Buildroot-6.4",
      "verdict": "reproduced",
      "duration_ms": 53795,
      "outputs": { "total": 34, "matched": 34, "diverged": 0,
                   "missing": 0, "extra": 0, "unverified": 0 },
      "messages": [],
      "artifacts": []
    },
    {
      "record": "<64 hex>",
      "name": "jq", "version": "1.8.1", "release": 3, "arch": "x86_64",
      "buildroot_repo": "Buildroot-6.4",
      "verdict": "diverged",
      "duration_ms": 120004,
      "outputs": { "total": 6, "matched": 5, "diverged": 1,
                   "missing": 0, "extra": 0, "unverified": 0 },
      "messages": ["jq/bin 1.8.1-3.x86_64: payload sha differs ..."],
      "artifacts": ["jq-rebuild.log", "jq-rebuild.json"]
    }
  ],
  "artifacts": [
    { "name": "jq-rebuild.log", "sha256": "<64 hex>", "size": 81234, "media_type": "text/plain" },
    { "name": "jq-rebuild.json", "sha256": "<64 hex>", "size": 2211, "media_type": "application/json" }
  ]
}
```

| Field | Rule |
|---|---|
| `schema` | `1`; anything else is refused. |
| `run_id` | ULID, equal to the path. |
| `started_at`, `finished_at` | RFC3339; `finished_at` not before `started_at`. |
| `tool`, `environment` | As in [`image-testing.md`](image-testing.md). `environment.kind` is `vm`, `container` or `hardware`. |
| `sample` | Free string-valued map saying how the builds were chosen (`dispatcher`, or an operator's list), so a run can be understood. Shown, never interpreted. |
| `results` | At least one. |
| `results[].record` | 64 lowercase hex: the provenance record's sha256. Should be a record a repo on this host publishes (a result whose record is gone is left out, see above), and `name`, `version`, `release` must equal its `[recipe]`, else the report is refused. At most once per run. |
| `results[].arch`, `buildroot_repo` | Display only. |
| `results[].verdict` | `reproduced`, `diverged`, `incomplete` or `error`. |
| `results[].outputs` | Counts from `pkg provenance rebuild --json`; all zero when no rebuild ran. `reproduced` requires `matched == total` and every other count zero. |
| `results[].messages` | Notes and error detail, in order. |
| `results[].artifacts` | Names from the run's `artifacts`. A `reproduced` result names none. |
| `artifacts[]` | As in [`image-testing.md`](image-testing.md): name pattern, sha256, size, the same closed media-type list. |

Counts per verdict are not in the report; the dispatcher derives them.

### Limits

| Limit | Value |
|---|---|
| Report body | 4 MiB |
| Results per run | 1000 |
| Messages per result | 100, each at most 8 KiB |
| Artifacts per run | 500 |
| One artifact | 512 MiB |

## Storage

```
/var/lib/dispatcher/
  repro-results/                      0750 dispatch:dispatch
    blobs/<sha256[0:2]>/<sha256>      one artifact, immutable
```

Apart from `test-results/`, so reaping one never has to count references
in the other. Records live in `orchestrator.db`:

- `repro_test_runs` -- one row per run: id, host, environment name, kind,
  description and profile, tool, sample, timestamps, received time, the
  digest of the canonical report, and the report.
- `repro_test_results` -- one row per result: run id, record, name,
  version, release, arch, buildroot repo, verdict, duration, output counts,
  messages.
- `repro_test_artifacts` -- `(run_id, name, sha256, size, media_type)`.
- `repro_findings` -- one row per build that ever had a `diverged` or
  `incomplete` result. See "Findings".

## Findings

A **finding** is the durable record of a build that did not reproduce. It
is opened the first time the dispatcher receives a `diverged` or
`incomplete` result for a record, and holds:

- the build: record, name, version, release, arch, and the verdict that
  opened it;
- `found_at`: the `received_at` of that first result, and its run id;
- `rebuilds` and `failures`: how many results the record has had, and how
  many of them were `diverged` or `incomplete`.

`error` never opens a finding: it says the harness could not reach a
verdict, which is about the test host, not the build.

A finding is **cleared** at most once, by a **superseding** build: another
record of the same package that a realizing repo pins now, while the
finding's own record is no longer pinned. That build clears it once it has
a `reproduced` result and no pair's newest result is `diverged` or
`incomplete`; a pair whose newest result is `error` neither blocks nor
counts. While any current build of the package has a failing pair,
nothing clears. A pass for the failing record itself never clears: a
build that diverges once and reproduces later is nondeterministic, and
stays open until a new pin replaces it.

The one exception is a **harness miss**: every failing result the record
has is `diverged` with outputs that are only unverified -- none diverged,
missing or extra -- so the harness could not compare an output (an
unfetchable published pkg-meta) and no rebuilt byte differed; or
`incomplete` with a message naming the test host's own storage failing
(`os error` 5, 28, 30 or 122, or a failed `cache write`), which an older
harness filed as an archive fault rather than `error`. A pass
received after the newest of those failures clears it, under the same
rule that no pair's newest result is `diverged` or `incomplete`. The
record clears itself: the clearing names its own record, and `cleared_at`
is that pass's `received_at`. One output that diverged, went missing or
appeared extra in any failing result keeps the general rule.

A finding also clears when its package is **removed from pins**: no
realizing repo pins any build of that name any more (a retired or renamed
package). It then has no superseding build, and `cleared_at` is when the
dispatcher first saw the name gone, never before `found_at`. While any
build of the name is still pinned, only a superseding build clears, so a
pin move never takes the place of a pass.

Clearing records the superseding build's record, version and release,
the run that cleared it, and `cleared_at`: the `received_at` of that
build's first `reproduced` result, or `found_at` when that came earlier.
None of these ever change again: later rechecks of the superseding build
do not move the finding, and a later failure of that build opens a
finding of its own. What does keep growing is the superseding build's
`rebuilds` and `reproduced` counts, and the failing record's own, so the
numbers behind each verdict stay visible.

The dispatcher refreshes findings after each recorded run and on the
reap sweep, before reaping, since a pin moves without a run. Counts never
go down: a refresh after the record's results were reaped keeps the last
counts seen.

## Retention

Results are kept while any repo on the host still publishes the record's
build, and are reaped with it, the same one-clock rule as image results.
Every kept result counts: the summaries, the build list and `next` read
the result columns of the whole table, never a newest-N window, so an old
build's only result is never dropped from them.
A record that leaves every repo takes its rows and every blob no remaining
row references. Repo GC is what retires a record, so the dispatcher checks
on its GC sweep interval rather than at the moment the blob goes; with no
stage repo root on disk at all it reaps nothing.

Findings are never reaped. A finding outlives its build's results, so the
history of what failed and what fixed it is complete.

## Reading

All require `viewer`.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/repro-tests/summary` | Distinct current builds tested, how many have a `(host, environment)` pair whose newest result is each verdict, and the newest report time. |
| `GET /api/v1/repro-tests/builds?verdict=&name=&current=&limit=` | Per record, newest first: name, version, release, each pair's newest verdict, and the newest result time. `verdict` keeps records with at least one pair at that verdict; `current=true` keeps current builds only. |
| `GET /api/v1/repro-tests/findings?state=&name=&limit=` | Findings (see "Findings"): open ones newest found first, then cleared ones newest cleared first. `state` is `open` or `cleared`; `limit` defaults to 1000. |
| `GET /api/v1/repro-tests/builds/{record}` | Every result for the record, newest first, with host, environment and run id. |
| `GET /api/v1/repro-tests/runs?host=&limit=` | Run summaries, newest first, with their verdict counts. |
| `GET /api/v1/repro-tests/runs/{run_id}` | The full run: report, host, derived counts, which artifacts are present. |
| `GET /api/v1/repro-tests/runs/{run_id}/artifacts/{name}` | The artifact, served as image test artifacts are. |

A **current** build is one a realizing stage repo pins now, the same set
`next` hands out from. Results for an older build stay until its record
leaves every repo (see Retention), but a newer pin has made its verdict
history: no one acts on a superseded build. So the summary counts current
builds only. When the realizing repos pin nothing readable every build
counts as current, so a missing mount hides nothing, and no finding
clears.

dispatch-web shows them on a page of its own, "Reproducibility": the
summary; every finding, open and cleared, with when it was found, when
and by which N-V-R it cleared or that its package was removed from pins,
and the rebuild counts on both sides, with the evidence of open ones;
apart from them, the current builds a pair last answered with `error`;
and the recent runs.

## Choosing what to rebuild

The dispatcher, not the harness, decides what is worth rebuilding next: it
is the only party that sees every host's results and every published build.

### `GET /api/v1/repro-tests/next?count=N&max_build_secs=S`

Requires `tester`, and is the one read that role grants. It answers with
up to `count` (at most 100) eligible builds, by the same record identity
results use:

```json
{
  "builds": [
    { "record": "<64 hex>", "name": "jq", "version": "1.8.1", "release": 3,
      "arch": "x86_64", "reason": "retest", "estimated_secs": 95 },
    { "record": "<64 hex>", "name": "cpio", "version": "2.15", "release": 6,
      "arch": "x86_64", "reason": "untested", "estimated_secs": 41 }
  ]
}
```

It changes nothing: no lease, no claim. Two hosts handed the same build
both rebuild it, which is a cross-host confirmation rather than waste, and
a host that never reports leaves nothing to expire.

### Which builds are eligible

A build is eligible when a **realizing** stage repo -- one whose
`realizes` names a registry -- pins it now. A repo's pins name one build
per package, so a build a newer pin has superseded is never handed out.

Repos that realize nothing are never read: a retired buildroot
generation, the seed. They keep old builds of packages the realizing
repos have since moved past, and each holds its own record of them, so
they would hand out dozens of builds no harness can address: a harness
rebuilding by name gets the current build, and the old record never gets
a result.

### How builds are picked

Each eligible build falls in one class, judged across every host's newest
result for its record:

| Reason | Build | Due when |
|---|---|---|
| `retest` | Some pair's newest result is not `reproduced`. | The newest result for it, from any host, is older than the retest delay. The delay starts at `retest_after_secs` and doubles with each result for the build, from any host, since the earliest failure in a failing pair's current run of failures, up to `retest_max_secs`. A build that keeps failing is retried less often rather than every run, and passes from other hosts do not reset that: a pair only a silent host could clear backs off to `retest_max_secs` instead of costing a retest every `retest_after_secs` for good. |
| `untested` | No result at all. | Always. |
| `recheck` | Every pair's newest result is `reproduced`. | Always. |

A request is filled with due `retest` builds first, at most
`retest_share` of `count` rounded up, oldest result first. A build whose
failing pair is this host's own sorts ahead of every other `retest`: only
this host's next result can end that pair, and handing the build to the
others instead leaves it failing while their results push the delay back.
After those, a build this host has not rebuilt yet sorts ahead of one it
has, since a second machine is what tells a nondeterministic build from a
broken host.

The rest is a **round robin** through every eligible build: `untested`
builds first, in random order so hosts asking at once mostly spread out,
then `recheck` builds, the one whose newest result is oldest first. A
build goes to the back of the rotation when it gets a result, so the
whole pinned archive comes round before any build repeats, and a host
never idles while anything is eligible. Fewer than `count` builds come
back only when fewer are eligible, and none when nothing is: a host then
has nothing to do and should not fall back to sampling.

### What a rebuild costs

A record's `build_id` is the farm job that built it, and that job's
`duration_s` is the estimate for rebuilding it: the farm builds twice for
the reproducibility gate, so it errs high, which is the safe side. A build
whose job row is gone is costed at the median of the ones that are known.

- A build estimated over `max_build_secs` is never handed out, in any
  class. Rebuilding the browser or LLVM ties a test host up for hours to
  check one package; an operator can still name it with `--package`.
- A host may lower that ceiling for itself with `?max_build_secs=`; it
  cannot raise it.
- The estimate does not order the rotation: cheapest first would hold
  the expensive builds back until every cheap one had been tried again.

The policy is the dispatcher's, in `dispatch.toml`:

```toml
[repro_tests]
retest_after_secs  = 21600     # 6 h
retest_max_secs    = 604800    # 7 d
retest_share       = 0.5
max_build_secs     = 3600
exclude            = []        # names never handed out, e.g. the browser
```

## What a harness must do

1. Hold a `tester` token whose `sub` is this host's name.
2. Ask `next` what to rebuild, unless an operator named the builds. A
   build that has moved on by the time it is rebuilt is reported under the
   record actually rebuilt.
3. Rebuild with `pkg provenance rebuild --json`, which needs no installed
   package and fetches what it reads; name the location of input repos no
   configured repo carries with `--input-base`.
4. Keep fetched inputs across runs. They are content-addressed and
   re-checked against every record that names them, so a cache never
   decides a verdict; it only spares the network the 250 MB a buildroot
   floor costs on every rebuild.
5. Tell `incomplete` from `diverged` from `error`: run `pkg provenance
   verify` first, and treat a rebuild that ends without its JSON report as
   `error`.
6. Keep the rebuild log and JSON report as artifacts for every result that
   is not `reproduced`.
7. Name each configuration with a stable `environment.name`.
8. Generate a fresh ULID per run; publish as described above.

## What is deliberately not here

- **Leases.** `next` advises; it never assigns, so there is nothing to
  time out or reclaim.
- **A gate.** A divergence is a finding to look at, not a stop.
- **Rebuilding the image's own packages.** The harness container is a
  clean `pkg` with a network, not a subject.
