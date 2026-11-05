# Package test results

Functional tests of single package builds, run by `ur-test` on test hosts:
one build installed into a disposable target and driven there. This is the
dispatcher's side of it: which builds are due a test, how hosts share them,
and how results come in. The harness side and the reasoning behind it are
in ur-test's `docs/design/package-tests.md`.

It sits beside [`image-testing.md`](image-testing.md) and
[`repro-testing.md`](repro-testing.md), reuses their transport, roles and
blob store, and moves all three uploads onto one endpoint.

## The test library

Tests are not stored or run here. They live in a **test library**: a
signed, static bundle that ur-test builds from its own tree and an operator
publishes to `http://ur-build.lan/test-library/`. That directory is
outside `/var/lib/dispatcher`, and the dispatcher never writes to it.

The dispatcher reads exactly one file of it, `index.json`, as data, after
verifying `index.json.sig` against the configured library key:

```json
{
  "schema": 1,
  "revision": "<40 hex: the git commit the bundle was built from>",
  "created_at": "2026-11-03T12:00:00Z",
  "harness": 1,
  "bundle": { "name": "bundle-<64 hex>.tar.zst", "sha256": "<64 hex>", "size": 412345 },
  "derived": { "digest": "<64 hex>" },
  "packages": {
    "jq": { "digest": "<64 hex>", "target": "container", "timeout_secs": 120, "harness": 1 }
  }
}
```

- `index.json.sig` is one line, `ed25519 <key-id> <128 hex>`, over the
  exact bytes of `index.json`. It is the format of `image.json.sig`, and
  the key id is the same first 8 bytes of sha256 over the public key.
- `derived` names the tests every package gets. `packages` lists the
  packages that also have tests of their own.
- A package's **tests digest** is the sha256 of the ASCII string
  `<derived.digest>:<packages[name].digest>`, with an empty right-hand side
  for a package that has no entry. Results carry it. A result whose tests
  digest differs from the one the current index gives is no longer
  current for that package.
- When the index cannot be fetched or does not verify, the dispatcher
  keeps using the last index that did and logs why. It never schedules
  from an unverified one.

## Uploads: one endpoint

```
PUT /api/v1/tests/runs/{run_id}
PUT /api/v1/tests/blobs/{sha256}
```

The report says which kind it is with a top-level `"kind"`: `"image"`,
`"repro"` or `"package"`. Each kind is validated and stored exactly as its
own contract says. The kind only chooses which contract applies.

- **An absent `kind`** is not guessed from the body. It is refused with
  `400`.
- **The old paths stay** (`/api/v1/image-tests/runs/...`,
  `/api/v1/repro-tests/runs/...` and their `blobs/`), and imply their kind.
  There `kind` is optional, so today's harnesses publish unchanged; a body
  that names another kind is refused with `400`. Package reports have no
  old path.
- **Run ids are one namespace.** A run id already recorded under another
  kind is `409`.
- **Blobs.** Each kind keeps its own content-addressed store
  (`test-results/`, `repro-results/`, `package-results/` beside the state
  directory), so reaping one never counts references in another. A blob is
  accepted when any incomplete run of this host, of any kind, declares it;
  it is streamed into the first declaring kind's store and copied into
  every other declaring kind's. When one store already holds it, the
  others get a copy and the answer is `200` without reading the body.

Status codes, idempotence, limits and media types are those of
`image-testing.md` for every kind.

## The package report (schema 1)

```json
{
  "kind": "package",
  "schema": 1,
  "run_id": "01M6...",
  "started_at": "2026-11-03T10:00:00Z",
  "finished_at": "2026-11-03T10:02:10Z",
  "package": {
    "record": "<64 hex>",
    "name": "jq", "version": "1.8.1", "release": 3, "arch": "x86_64",
    "closure": "sofar-gnome51-20261015",
    "reason": "promoted",
    "inputs": [
      { "name": "oniguruma", "subpkg": "lib", "version": "6.9.10", "release": 2 }
    ]
  },
  "base": { "composition": "container-base", "build_id": "01M6...", "signature_verified": true },
  "library": { "revision": "<40 hex>", "index_sha256": "<64 hex>",
               "tests_digest": "<64 hex>", "verified": true },
  "tool": { "name": "ur-test", "version": "0.4.0", "details": {} },
  "environment": { "name": "podman", "kind": "container", "description": "...", "profile": {} },
  "checks": [
    { "id": "derived.binaries-start", "family": "derived", "title": "...",
      "status": "pass", "duration_ms": 900, "messages": [], "artifacts": [] }
  ],
  "artifacts": []
}
```

| Field | Rule |
|---|---|
| `package.record` | The provenance record's sha256, as in repro-testing. It must be a record that a realizing repo publishes, or that a closure store publishes when `closure` is set, and `name`, `version` and `release` must equal its `[recipe]`. Otherwise `404`, or `422` when the record exists but names another recipe. |
| `package.closure` | Optional. Present when the build was installed from that closure's store; the record must then be in that store. |
| `package.reason` | The `next` reason the host was handed, or `manual`. Recorded and shown; never trusted for scheduling. |
| `package.inputs` | The whole installed set of the target after the subject was installed: the base image's packages plus the subject's closure, not a computed per-subject dependency closure. Each entry is `{name, subpkg, version, release}` with an optional `digest` (64 hex when present; `pkg list --json` gives none). At most 2000 entries. This is what `inputs-changed` compares against current pins, by `(name, version, release)`. |
| `base` | The image the target started from. Must be a published build, as `image.composition`/`image.build_id` must for an image run. |
| `library.revision`, `index_sha256` | Which library was used. Free hex; not checked against the current index, since an older revision is a legitimate result. |
| `library.tests_digest` | As defined under the test library. Keys whether the result is current. |
| `library.verified` | Whether the harness verified the index signature. A run with `false` (a working-tree library) is refused with `400`: it can't be reproduced by anyone else. |
| `environment.kind` | `container` or `vm`; `hardware` is `400`. |
| `base` not published | `404`; a base whose compose job exists but whose build directory is gone is `410`, as for image runs. |
| everything else | As in the image report. |

The result is keyed per (record, closure, tests digest, environment name,
host). As with the image report, counts and verdicts are derived from
`checks`, never sent.

## Choosing what to test

### `GET /api/v1/package-tests/next`

```
?count=8&targets=container,vm&arch=x86_64&harness=1&max_secs=900
```

This requires `tester`. Every parameter is optional: `count` defaults to
8, `targets` to `container`, `harness` to 1, `max_secs` to the configured
ceiling, and without `arch` every arch is a match (`noarch` always is).
Up to `count` (at most 100) subjects come back:

```json
{
  "library": { "revision": "<40 hex>", "index_sha256": "<64 hex>" },
  "subjects": [
    { "record": "<64 hex>", "name": "jq", "version": "1.8.1", "release": 3, "arch": "x86_64",
      "closure": null, "repo": "http://ur-build.lan/Sandcastle/",
      "reason": "promoted", "target": "container", "tests_digest": "<64 hex>",
      "estimated_secs": 60, "hold_until": "2026-11-03T10:20:00Z" }
  ]
}
```

- **Filtering.** A subject comes back only when the host can run it:
  - its package's `target` is in `targets`, with a package that has no
    entry counting as `container`;
  - its `harness` is at most the host's;
  - its arch matches;
  - its estimate is within `max_secs` and the configured ceiling.
- **Holds.** Handing out a subject records a hold: (host, record, closure),
  until `now + max(2 * estimated_secs, 600)`. A held subject is not handed
  to another host until a result for it arrives or the hold lapses. The
  holding host can be handed it again, with the hold renewed. Holds live
  in memory: a restart forgets them, which costs at most some duplicated
  work. There is no release call.
- **`repo`** is where the host installs the build from: the realizing
  repo's root, relative to the dispatcher's repos directory, under
  `repos_url` (default: the scheme and host of `library_url`), so
  `repos/Sandcastle/Base` is `http://ur-build.lan/Sandcastle/Base/`. A root
  outside the repos directory is named by its repo name.
- **Nothing to do.** When nothing is due, `subjects` is empty, and the
  host should idle. Package tests never fill spare capacity on their own.

### Which builds are eligible

These are the repro-tests rules:

- builds pinned now by a realizing stage repo;
- builds in a closure store, when `closure_stores_url` is configured.

Until it is configured, the `closure`, `baseline` and `rdep` classes
below hand out nothing. They are not implemented yet in any case: they
need a list of every live closure store (the dispatcher knows only the
ones a closure compose used) and the runtime dependencies of every pinned
build, which nothing in the dispatcher records today. `closure_stores_url`
is accepted and has no effect. Closure stores are not served over HTTP today. The
static server only aliases `closure-images/`, deliberately never
`store/`. Serving closure stores to test hosts is a separate decision, and
a read-only alias at `/closure-stores/<closure>/` is the shape it would
take.

### How subjects are ranked

A result is **current** for a subject when one exists, from any host, with
that subject's current tests digest and the same target class. Classes are
listed in order; a request is filled from the first class downward.

| Reason | Subject | Due when |
|---|---|---|
| `closure` | A closure-store build whose (name) differs in record from the realizing repo's current pin. | No current result. |
| `baseline` | The realizing repo's build that a `closure` subject replaces. | No current result. |
| `rdep` | Builds pinned by a realizing repo that have an entry under the index's `packages` and depend at runtime on a `closure` subject's name. Ranked base, then common, then by how many packages depend on them, at most `rdep_cap` per closure subject. | No current result whose `inputs` include the closure's build of the dependency. Its `closure` field is that closure, and the host installs it with the closure store overlaid. |
| `promoted` | A realizing-repo build. | No result of any kind for this record. |
| `confirm` | A subject whose newest current result has a `fail` or `error` check. | For a host without a current result of it, while fewer than two hosts have one. Otherwise backed off like repro-tests' `retest`: `confirm_after_secs` after the newest current result, doubling with each failing current result in a row, to `confirm_max_secs`. So a lone failing host retries on the backoff instead of every time it asks. |
| `tests-changed` | A realizing-repo build with results, none of them current. | Always. |
| `inputs-changed` | A base or common build whose newest current result lists an `inputs` entry whose name the realizing repos now pin at a different version-release. Entries for names no realizing repo pins are ignored. | Within the recheck budget. |
| `recheck` | A base build whose newest current result is older than `recheck_base_days`, or a common one older than `recheck_common_days`. | Within the recheck budget. |

- Within a class, subjects this host has not tested come first. After
  that, the subject whose newest result is oldest comes first, and
  untested ones go in random order, so hosts asking at once spread out.
- **The recheck budget** is per host and per UTC day. The `estimated_secs`
  of the `inputs-changed` and `recheck` subjects handed to a host that day
  may not exceed `recheck_hours_per_day`. On top of that, those two classes
  are capped at `recheck_share` of any one answer, rounded up.
- Base and common builds are those pinned by a repo realizing the `base`
  or `common` registry.
- Builds of packages outside the base and common registries are only
  handed out as `closure`, `baseline`, `promoted`, `confirm` or
  `tests-changed`.
- **Estimates** come from the median `finished_at - started_at` of this
  package's results. A package with none gets the median across its target
  class, or 300 s when there are none at all.

The policy lives in `dispatch.toml`:

```toml
[package_tests]
library_url           = "http://ur-build.lan/test-library/"
library_key           = "<64 hex ed25519 public key>"
library_refresh_secs  = 300
closure_stores_url    = ""          # unset: no closure classes
repos_url             = ""          # unset: library_url's scheme and host
rdep_cap              = 20
recheck_share         = 0.25
recheck_hours_per_day = 4
recheck_base_days     = 7
recheck_common_days   = 30
confirm_after_secs    = 3600
confirm_max_secs      = 604800
max_secs              = 3600
exclude               = []
```

Without `library_url` and `library_key`, `next` answers `503` naming the
missing keys, and package reports are still accepted. With both set but no
index verified yet, `next` also answers `503`, with the last refresh's
error. `repos_url` (unset by default) is where test hosts reach the stage
repos; see `repo` above.

## Reading

| Endpoint | Answers |
|---|---|
| `GET /api/v1/package-tests/runs?limit=` | Newest runs, as image-tests' list does. |
| `GET /api/v1/package-tests/runs/{run_id}` | One run in full, with its artifacts. |
| `GET /api/v1/package-tests/runs/{run_id}/artifacts/{name}` | An artifact, served as image-tests serves them. |
| `GET /api/v1/package-tests/packages?registry=&limit=` | Per package name, its realizing repo build's newest current result per host (or that host's newest result, marked not current, when it has no current one): counts, whether each passed, tests digest, and whether the result is current; and the build's `verdict` over them, below. Untested builds are listed with no results. `limit` defaults to 10000. |
| `GET /api/v1/package-tests/summary` | Totals over the realizing repos' builds: tested, current, and how many have each verdict (`failing` for `fail`, then `unconfirmed`, `disputed`, `inconclusive`), untested; and the library revision and index digest in use. |

All of these are readable with `viewer`.

### Verdicts

One host's result is not the package's. A host that is loaded, mid-upgrade
or missing a tool fails on its own, and the harness breaks in ways a check
cannot always tell from the package failing; a real failure fails the same
on every host that runs it. So a build's `verdict` takes every host's
current result together:

| Verdict | When |
|---|---|
| `pass` | A host passed it, and none failed it. |
| `fail` | Two hosts or more failed it, and none passed it. |
| `unconfirmed` | One host failed it, none passed it. `confirm` hands it to a second host. |
| `disputed` | Hosts failed it and hosts passed it: a flake, or something host-specific, to look into rather than count. |
| `inconclusive` | Every current result ended with `error` checks and none with a `fail`: nothing was found out. |
| `untested` | No current result. |

A result fails on a `fail` check. A result with `error` checks and no
`fail` one takes no side: it does not make a package failing, and it does
not stop a pass elsewhere counting. Only `fail` is counted as failing.

dispatch-web's `#/tests` view gains a functional column group next to the
check-phase counts: pass, fail, error and skip, the host count, and a mark
when the result is not current.

## Retention

Package test results follow the repro-tests rule: a result whose record
no repo and no closure store publishes any more is dropped together with
its blobs, in the same sweep. A closure build's result is kept while the
closure store it names, one a closure compose recorded, still holds its
record; with no stage repo root on disk no repo build's result is dropped.

## What is deliberately not here

- **Running tests.** The dispatcher never fetches the bundle and never
  runs a test.
- **A gate.** A failing package test is advisory, like the check phase.
- **Writing the library.** The library is published by its operator with
  its own key. No dispatcher credential can change it.
