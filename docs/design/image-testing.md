# Image testing results

How the results of functional tests run against published images get back
to the build host, what is recorded about them, and how they are read.

The tests themselves are not here. They run in `ur-test`, a separate repo,
on test hosts that pull images from the image store
([`image-store.md`](image-store.md)) and boot or run them. This document is
the other half: the ingest interface those hosts publish to, the store
behind it, and the views over it. It is also the wire contract a harness
implements; section [What a harness must do](#what-a-harness-must-do) is the
checklist.

It is Part 2's side of [`package-testing.md`](package-testing.md). Like
Part 1, results are **advisory**: recorded and shown, never a publish,
promotion or retention gate.

## What a result is about

A test result is about three things at once, and none of them may be
dropped:

- **The build.** `<composition>/<build-id>`, the identity the image store
  assigns. Not the composition's `version`, not "latest": a result about
  "latest" means nothing once `latest` moves. The build may be in the main
  store or be a closure image (see [Closure images](#closure-images)); the
  build id names it either way.
- **The host.** The machine that ran the test. It is the `sub` of the token
  the result was published with, never a field in the payload, so one host
  cannot publish as another.
- **The environment.** One host may test the same build under several
  configurations -- a VM with UEFI and 4 GiB, a VM with 1 GiB, bare metal
  on the NIC that needs firmware. The harness names each configuration
  (`environment.name`) and describes it (`environment.profile`).

The unit of truth is therefore a **run**, and a run belongs to a
`(build, host, environment)` triple. A build is never reduced to a single
pass/fail:

- A build **passes on** a triple when that triple's newest run has no
  `fail` and no `error` check.
- The build view shows every triple that reported, and the headline is
  "passes on N of M" -- "fails on N of M" once any triple fails. One host
  passing says nothing about another, and a build no host has tested yet is
  "untested", not "passing".
- An older run for the same triple is history, not a vote.

## Transport and authentication

Test hosts reach the dispatcher API through `dispatch-web`, which already
listens on the LAN (`:8081`) and proxies `/api/v1/*` to the dispatcher's
Unix socket, streaming request bodies without buffering them. No new
listener, no new service.

Each host holds its own PASETO token with the **`tester`** role
([`rbac.md`](rbac.md)):

```
dispatch token-mint --role tester --sub <host> --exp-secs <n>
```

- `tester` grants the ingest endpoints below and one read, the
  closure-images discovery ([Closure images](#closure-images)), and
  nothing else. It is
  orthogonal, like `signer`: it does not imply `viewer`, and `admin` does
  not imply it. A test host's credential should be useless for anything but
  reporting, and a human's token is not a host.
- The token's `sub` is the host name. It must match
  `^[a-z0-9][a-z0-9.-]{0,62}$`; a `tester` token whose `sub` does not is
  refused, so a host name is always safe to use as a path segment and a
  label.
- There is no revocation. A lost token is contained by its expiry, which is
  acceptable on a LAN. The transport is plain HTTP on the LAN, so a token is
  visible to anything that can sniff it; the same holds for every other
  token the dispatch-web proxy carries today.

## Publishing a run

Two steps, both idempotent, both safe to retry blindly:

1. **`PUT /api/v1/image-tests/runs/{run_id}`** -- the report (JSON, below),
   which declares every artifact by sha256. The dispatcher validates it,
   records the run, and answers with the artifacts it does not already hold.
2. **`PUT /api/v1/image-tests/blobs/{sha256}`** -- one artifact's raw bytes,
   for each blob the first step reported missing. Artifacts are
   content-addressed, so a blob already uploaded by any run is never sent
   twice.

A run is **complete** when every artifact it declares is present. An
incomplete run is recorded and shown -- its checks are real -- but marked
as missing artifacts. A harness that crashed between the two steps simply
repeats both.

### `PUT /api/v1/image-tests/runs/{run_id}`

`run_id` is a ULID the harness generates. It must equal the report's
`run_id`.

| Status | Meaning |
|---|---|
| `201 Created` | New run recorded. |
| `200 OK` | The same host already published an identical report under this id. Nothing changed. |
| `400 Bad Request` | The body does not parse, violates the schema, or exceeds a limit. |
| `403 Forbidden` | The token is not `tester`, or its `sub` is not a valid host name. |
| `404 Not Found` | No such composition or build was ever published, in the main store or under any closure. |
| `409 Conflict` | This id exists with different content, or belongs to another host. A run is immutable; a re-test is a new run id. |
| `410 Gone` | The build's compose job exists but its build directory does not: retention reaped it, a closure-images GC removed it, or designer reaped the whole closure. Nobody can fetch it to test it any more. |
| `422 Unprocessable Entity` | The report's `image.files` do not match the build's `image.json`, or `image.closure` names a closure other than the one the build was found under: the host tested something other than what it names. |

Both `200` and `201` return:

```json
{ "run_id": "01M2...", "complete": false, "missing": ["<sha256>", "..."] }
```

"Identical" compares the parsed report, not its bytes, so re-serializing on
a retry does not turn into a conflict.

### `PUT /api/v1/image-tests/blobs/{sha256}`

The body is the artifact's raw bytes (`Content-Type` is ignored; the report
declared the media type).

| Status | Meaning |
|---|---|
| `201 Created` | Stored. |
| `200 OK` | Already present. The body was not read. |
| `400 Bad Request` | The path is not 64 lowercase hex, or the bytes did not hash to it, or their length is not the declared size. Nothing is stored. |
| `404 Not Found` | No incomplete run of this host declares this blob. A host cannot use the store for anything its reports did not name. |
| `413 Payload Too Large` | Larger than the declared size or the blob limit. |

The bytes are hashed as they stream to a temporary file beside the store and
renamed into place only once the digest and length check out, so a torn
upload never becomes a blob.

## The report (schema 1)

```json
{
  "schema": 1,
  "run_id": "01M2Q3VZ8K6H3T1Y0B7C4D5E6F",
  "started_at": "2026-09-13T10:00:00Z",
  "finished_at": "2026-09-13T10:01:02Z",
  "image": {
    "composition": "generic-cloud",
    "build_id": "01M1ZNDBMQSQN1EGQHRK0P23Q0",
    "closure": "sofar-gnome51-20261015",
    "signature_verified": true,
    "files": [
      { "path": "generic-cloud.qcow2", "sha256": "<64 hex>", "size": 495568896 }
    ]
  },
  "tool": { "name": "ur-test", "version": "0.1.0", "details": { "qemu": "10.1.0" } },
  "environment": {
    "name": "q35-ovmf-4g",
    "kind": "vm",
    "description": "qemu q35, OVMF, virtio disk, SLIRP",
    "profile": {
      "cpu_model": "AMD Ryzen 9 7950X",
      "accel": "kvm",
      "memory_mib": "4096",
      "vcpus": "4",
      "firmware": "edk2-ovmf 2025.05"
    }
  },
  "checks": [
    {
      "id": "boot.system-running",
      "family": "boot",
      "title": "the system reaches a fully running state",
      "status": "pass",
      "duration_ms": 180,
      "messages": ["running"],
      "artifacts": []
    },
    {
      "id": "screen.matches-golden",
      "family": "screen",
      "title": "the desktop matches its golden capture",
      "status": "fail",
      "duration_ms": 2400,
      "messages": ["2.82% of pixels differ (limit 1.00%)"],
      "artifacts": ["desktop.actual.png", "desktop.diff.png"]
    }
  ],
  "artifacts": [
    { "name": "serial.log", "sha256": "<64 hex>", "size": 81234, "media_type": "text/plain" },
    { "name": "desktop.actual.png", "sha256": "<64 hex>", "size": 731002, "media_type": "image/png" },
    { "name": "desktop.diff.png", "sha256": "<64 hex>", "size": 90211, "media_type": "image/png" }
  ]
}
```

| Field | Rule |
|---|---|
| `schema` | `1`. Any other value is refused, so a future shape is an explicit bump rather than a silent misread. |
| `run_id` | ULID, equal to the path. |
| `started_at`, `finished_at` | RFC3339; `finished_at` not before `started_at`. |
| `image.composition`, `image.build_id` | Must name a published build, in the main store or a closure's `images/`. |
| `image.closure` | Optional. The closure whose image store the harness fetched the build from, or absent for the main store. When present it must equal the closure the dispatcher found the build under (`422` otherwise, including when the build is in the main store); when absent nothing is asserted. Where the run is recorded is never taken from this field. |
| `image.signature_verified` | Whether the harness verified `image.json.sig` against the image key before testing. Recorded and shown, not enforced: an unverified run is flagged in every view. |
| `image.files` | The files the harness tested, as `image.json` lists them. Every entry must match the manifest's path, sha256 and size. A harness that tested a subset (an OCI config blob only) lists that subset. |
| `tool` | `name` and `version` are required; `details` is a free string map for tool-chain versions. |
| `environment.name` | `^[a-z0-9][a-z0-9._-]{0,62}$`. Stable across runs of the same configuration: it is what makes two runs comparable. |
| `environment.kind` | `vm`, `container`, or `hardware`. |
| `environment.description` | One human line. |
| `environment.profile` | Free string map describing the configuration: CPU model, accelerator actually used (not requested), memory, vcpus, firmware, disk bus. Shown as a table and compared across hosts; never interpreted. |
| `checks` | At least one: a run with no checks has no verdict. |
| `checks[].id` | Stable identifier, `^[a-z0-9][a-z0-9._-]{0,127}$`, unique within the run. Rows of the build matrix are keyed on it. |
| `checks[].family`, `title` | Grouping and a human line. |
| `checks[].status` | `pass`, `fail`, `skip` or `error`. `fail` means the image is wrong; `error` means the check could not reach a verdict. Both fail the run. |
| `checks[].duration_ms` | Wall time. |
| `checks[].messages` | Notes, evidence, skip reason or error detail, in order. |
| `checks[].artifacts` | Names from the run's `artifacts` that are this check's evidence. |
| `artifacts[].name` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, unique within the run. No path separators: a name is a label, not a path. |
| `artifacts[].sha256`, `size` | Of the bytes the harness will upload. |
| `artifacts[].media_type` | One of `text/plain`, `text/html`, `application/json`, `image/png`, `image/jpeg`, `application/octet-stream`. |

Counts and the run verdict are **not** in the report. The dispatcher derives
them from `checks`, so a report cannot disagree with itself.

`image.closure` is left out of the serialized report when absent, so the
digest a replay is compared against is the same as before the field
existed. When present it is part of the report like any other field: a
replay that adds or drops it is a different report, and `409`.

### Limits

| Limit | Value |
|---|---|
| Report body | 4 MiB |
| Checks per run | 2000 |
| Messages per check | 100, each at most 8 KiB |
| Artifacts per run | 500 |
| One artifact | 512 MiB |

A harness that hits a limit gets `400`/`413` naming it. Truncating a journal
dump to fit is the harness's decision, not something the dispatcher does
silently.

### Why the media types are a closed list

Artifacts are served back through the same origin as the dispatch-web SPA,
where the viewer's browser holds a token. Every artifact is therefore served
with `X-Content-Type-Options: nosniff` and `Content-Security-Policy:
sandbox`, and `application/octet-stream` always as an attachment.

`text/html` is accepted for a harness's own report page. A bare `sandbox`
directive, with no `allow-*` token, renders it in an opaque origin with
scripts, forms, plugins and top-level navigation disabled: the page cannot
read the SPA's storage or act as the viewer, while its inline styles still
apply. dispatch-web frames it by its artifact URL and never reads, writes or
injects into the framed document, so that header -- not the frame's own
attributes -- is what the report runs under.

That protection rests on the header, which every current browser honors. A
browser that ignored it would run a report's script on this origin, which is
why the list stays closed -- one more type is a decision, not a default.

## Closure images

A closure image ([`image-store.md`](image-store.md), "Closure images") is
a build like any other: its build id is its compose job id, and it is
published under `<closures-root>/<closure>/images/<composition>/builds/<build-id>/`
in the main store's layout. A harness tests it and reports it exactly as
it does a main-store build.

**Locating the build.** The dispatcher finds a reported build by its build
id, wherever it was published. It reads the compose job with that id: if
the job composed `image.composition` and its run recorded a closure store
(`runs.closure_store`, set for a `_closure-composition` run), the build is
looked for in that store's sibling `images/`; otherwise in the main store.
The closure's name is the name of the directory holding the store -- the
same segment the static server serves it under. Where the build was found
is what the run records: the closure's name, or none for the main store.
The payload never decides it; `image.closure` is only checked against it.

- The build directory's `image.json` exists: accepted, and `image.files`
  is checked against it as for the main store.
- The compose job exists but the directory does not: `410`. For a closure
  build that is retention under the closure's `images/`, a
  closure-images GC, or designer reaping the closure.
- No such compose job, and no such build in the main store: `404`.

**Discovery.** A test host learns which closure images exist from

```
GET /api/v1/image-tests/closure-images
```

readable with `tester` (a host's own token) or `viewer`. It answers every
open closure that has images on disk, and for each composition the build
its `latest` symlink points at:

```json
{ "closures": [ { "name": "sofar-gnome51-20261015",
                  "compositions": [ { "name": "live-usb",
                                      "latest": "01M51K5A6FQFW5BGAM8DAJP8N0",
                                      "patched": false } ] } ] }
```

- The source of truth is the dispatcher's own record of closure composes:
  every distinct closure store a `_closure-composition` run recorded,
  read on disk at its sibling `images/`. The dispatcher wrote every one of
  those trees and is configured with no closures root of its own, so this
  is the complete set; a closure designer has reaped is simply no longer
  on disk.
- A closure designer has abandoned or completed is left out. The
  dispatcher cannot ask designer, so designer keeps a `closed` file beside
  the closure's store (`closures/<name>/closed`, holding the state) in step
  with its journal, synced by the design loop at most once a minute, and
  removes it when the closure is revived. The images stay on disk, and on
  the build's pages, until closure-images GC removes them; they are only no
  longer offered for testing.
- `latest` is the target of `<composition>/latest`; `patched` is that
  build's row in the composition's `index.json`. A composition with no
  resolvable `latest`, and a closure with no such composition, are left
  out.
- Closures are ordered newest first by their newest `latest`, and
  compositions within one the same way. Build ids are job ULIDs, so that
  is compose order.

The host then fetches `index.json`, `image.json` and the artifact from
`<closure-images-url>/<closure>/<composition>/...` (on the build host,
`http://ur-build.lan/closure-images/<closure>/`) exactly as it does from
the main store's base URL, and may report `image.closure` to have the
dispatcher confirm it.

## Storage

```
/var/lib/dispatcher/                  0750
  test-results/                       0750 dispatch:dispatch
    blobs/<sha256[0:2]>/<sha256>      one artifact, immutable
```

A sibling of `images/`, but **not** `0755` and not web-served: results carry
console logs and screenshots of seeded accounts, so they are read through
the API with a token, never by URL. The dispatch-web proxy supplies the
viewer token for a browser, as for every other read.

The records live in `orchestrator.db`:

- `image_test_runs` -- one row per run: the run id, host, composition,
  build id, the closure the build was found under (`NULL` for the main
  store), environment name, kind, description and profile, tool, the
  timestamps, `signature_verified`, the derived counts and verdict, when it
  was received, the digest of the canonical report used for replay
  comparison, and the report itself.
- `image_test_checks` -- one row per check, for the build matrix.
- `image_test_artifacts` -- `(run_id, name, sha256, size, media_type)`.
  Whether the blob is present is the filesystem's answer, not a column that
  can drift from it.
- `image_test_runs.reaped_at` -- when retention reaped the build; `NULL`
  while it is on disk.

## Retention

A main-store build's results outlive it as history. When the image store
reaps a build (the compose worker, after publishing), the same step keeps
that build's runs, checks and reports, marks the runs `reaped_at`, deletes
their artifact rows, and unlinks every blob no remaining run references. The
screenshots and console logs are what take the space, and they are only
worth reading while the image they show can still be fetched and booted;
the counts, the check matrix and the report's messages are a few kilobytes
a run and are what a composition's history is read for. Then the
composition's oldest results go: `[compose] keep_test_history` (default
100, never fewer than `keep_builds`) builds with results are kept, newest
first by build id, and every run of an older one is deleted. `latest` is
never reaped, so its artifacts never are either.

A closure image's results live exactly as long as the build: a closure's
builds are experiments, not the composition's history. Every path that removes a
closure build removes its results in the same step: the retention after a
closure compose (the per-composition count under that closure's
`images/`), and `POST /api/v1/closure-images/gc`, which deletes the runs,
checks and artifact rows of every build it removed and then the blobs
nothing references. Designer can also delete a closure's whole directory
without the dispatcher (reaping the closure), so the dispatcher's periodic
GC sweep additionally prunes the results of every closure build whose
build directory no longer exists, or whose compose job no longer says
where it was.

Both clocks run off the build: artifacts go when the build does, so no
image still served loses its evidence, and results go when the composition
has `keep_test_history` newer builds with results.

## Reading

All require `viewer`, except the closure-images discovery above, which a
`tester` token may also read.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/image-tests/builds?composition=&closure=&limit=` | Per build, newest first: how many `(host, environment)` triples reported, how many pass, how many fail, how many runs are incomplete or unverified, the newest report time, and whether the build has been `reaped` (its results are history, without artifacts). Main-store builds only, unless `closure=` names a closure, in which case that closure's builds only: a closure's experiments never show up in a composition's own history. |
| `GET /api/v1/image-tests/builds/{composition}/{build_id}` | The build view: every triple's newest run, and one row per check id with each triple's status in it. Build ids are unique across stores, so no closure is needed to name one. |
| `GET /api/v1/image-tests/runs?composition=&build_id=&host=&closure=&limit=` | Run summaries, newest first. Without `closure=`, runs of every store; with it, that closure's only. |
| `GET /api/v1/image-tests/runs/{run_id}` | The full run: report, host, derived counts and verdict, completeness, and which artifacts are present. |
| `GET /api/v1/image-tests/runs/{run_id}/artifacts/{name}` | The artifact's bytes under its declared media type. |

Run summaries, build summaries and the build view all carry `closure`:
the closure's name, or `null` for the main store; and `reaped`, true once
retention has removed the build from the image store.

dispatch-web shows each build's "passes on N of M" (or "fails on N of M")
headline in the images pages' build tables (`#/images/<composition>`
lists 100 builds, reaped ones included), and in the
closure page's images table, which reads its closure's aggregates. Clicking it
opens a modal that frames
the HTML report of each of the build's runs, one at a time, by artifact URL.
The harness's report is the detail view; dispatch-web renders no check
matrix or run page of its own.

## A host that updates in place

A bare-metal host is not given an image. It runs an installed system that
updates from the live repositories, and it follows a `pins` composition
([`images.md`](images.md)) to learn that they moved. A plain `pkg upgrade`
would not land it on any particular build: it converges onto whatever the
repos pin at that moment, so a host that picks up build N after the repos
have moved again is running something newer than N.

So such a host converges onto the build it is told to test:

1. Fetch the build's pins file, or its `image.json`; both list the same
   `(name, subpkg, version, release, digest)` entries.
2. Run `pkg upgrade --to <file>`. In one transaction every entry the file
   names ends up installed at exactly the digest the file names: upgrades,
   downgrades, rebuilds at an unchanged N-V-R, and entries the host did
   not have yet. Packages the host has beyond the build are left alone.
3. The build it reports against is the build it converged to, by build id.

The file selects; it does not confer trust. Every manifest the transaction
uses verifies against the host's own configured repo chain exactly as a
plain `pkg upgrade` does, and the file's `repos` and `trust_keys` stay
advisory. An entry whose digest no configured repo serves is a refusal that
names it, never a fallback to another build, and so is a package beyond the
build that the pinned set would leave with a dependency nothing satisfies.
Either refusal is an `error` run rather than a test: the host could not be
put on the build it was asked to test.

A host that updated with a plain `pkg upgrade` instead can still attribute
by digest afterwards: export its own pins (`pkg offline export-pins`) and
take the newest `pins` build in which every entry the host has installed
carries the same `sha256` on the host. Entries the host does not have are
not compared, and neither are packages the host has beyond the build. If no
published build matches, the repos moved after the newest one, and the host
is out of step with the composition.

The environment is the machine: `environment.name` names the host's
hardware configuration, the same way a VM harness names its profile.

## What a harness must do

The contract, for `ur-test` or anything else that publishes:

1. Hold a `tester` token whose `sub` is this host's name, from
   `dispatch token-mint --role tester --sub <host>`.
2. Test a build named by its build id, and record that id -- not `latest`.
   A host that updates in place names the build it converged to, per the
   section above. A closure image is found through
   `GET /api/v1/image-tests/closure-images` and fetched from its closure's
   static base URL; the report may name its closure in `image.closure`.
3. Verify `image.json.sig` before testing and report whether it did.
4. Name each configuration it tests with a stable `environment.name`, and
   describe it in `environment.profile` with what was actually used.
5. Keep the evidence a failure needs -- at least the serial console log --
   as artifacts, referenced from the checks they support.
6. Optionally declare its own report page as a `text/html` artifact. It is
   viewed sandboxed, framed in dispatch-web, so it must work without script:
   any interactivity, such as filtering checks by status, is CSS.
7. Generate a fresh ULID per run; never reuse one for a re-test.
8. `PUT` the report, then `PUT` every blob listed in `missing`. On any
   network error, repeat both from the start.

## What is deliberately not here

- **Scheduling tests.** Hosts decide what and when to test; the dispatcher
  does not dispatch test work or know which hosts exist until they report.
- **A gate.** Nothing waits on a result. Whether a failing image should stop
  being `latest`, or block a promotion, is a later decision with its own
  design.
- **Notifications.** A failure is visible in dispatch-web, nothing more.
