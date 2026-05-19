# FIXME

Issues found during code review. Not yet triaged into per-component STATUS or
issues tracking; this is a holding area.

## Enhancements

### dispatch-web: target_id cells should link to a target detail view

- **Files:** `dispatch-web/src/designer.rs` (ProposalView, BlockView,
  AttemptView), `dispatch-web/static/bundle.js` (renderProposalsTable,
  renderBlocksTable, renderAttemptsTable).
- **Today:** `run_id` cells in the attempts table link to `#/builds/<run_id>`;
  `target_id` cells across proposals / blocks / attempts render as sha-styled
  text with the full ULID in a `title` tooltip but no navigation.
- **Gap:** there's no per-target detail view in dispatch-web. An operator
  inspecting "what is target 01KRYVV...?" has to `journal_query` by hand.
- **Fix shape:** add a `#/designer/targets/<target_id>` SPA route + a
  matching backend projection (the target row + its attempts + open blocks +
  current proposal if any + recipe_path with a follow-link). Then turn every
  existing target_id cell into an anchor.
- **Severity:** UX gap, not a bug. Worth doing once an operator has
  navigated past a couple of pending proposals / open blocks by hand and
  wished for a "show me this target" shortcut.

### dispatch-web: builds page ordering, column shape, missing job summary

- **Files:** `dispatch-web/static/bundle.js` (`viewBuildsList` +
  `renderBuildsTable`), possibly `dispatch-web/src/server.rs` /
  dispatcher's `/api/v1/jobs` shape if a richer projection is needed.
- **Today:**
  - Builds are not ordered newest-first; operators end up scrolling to
    find the latest run.
  - Each per-state column (ok / fail / running / pending / ...) eats a
    column of its own. Compresses badly on narrow screens and most
    columns are zero for most builds.
  - No summary of included packages or job time, so an operator
    inspecting the list can't tell at a glance what a build was for or
    how long it ran.
- **Fix shape:**
  - Sort by `started_at` DESC at the projection layer (matches every
    other list view in the SPA).
  - Collapse the per-state counts into a single compact glyph strip
    (e.g. `8 ok / 1 fail / 2 wait`) or a stacked-bar cell -- one
    column, same information.
  - Add at minimum: per-build start time + duration, and a brief
    "packages" hint (top 3 recipe names + count, or just the seed
    recipe if the run is single-package).
- **Severity:** UX gap. Bites hardest when the build cadence picks up
  and you're scanning for the most recent attempt of package X.

## Bugs

### triggers-core: depmod watch glob is too shallow

- **File:** `triggers-core/src/default.rs`
- **Rule:** `depmod`, watch pattern `/usr/lib/modules/*`
- **Issue:** Single `*` does not cross `/` (see `triggers-core/src/glob.rs`).
  Kernel module files live at `/usr/lib/modules/<kver>/kernel/...`, depth >= 2
  below `/usr/lib/modules/`. A module install or update therefore does not match
  this watch pattern and `depmod -a` does not fire.
- **Fix:** change to `/usr/lib/modules/**`, matching the convention used by
  every other deep-tree rule in the file.
- **Severity:** bug -- silently breaks the kernel-module trigger path.

### pkg-tar: write_bundle accepts uppercase hex in manifest payload.sha256

- **File:** `pkg-tar/src/write.rs`, fn `decode_payload_sha256`
- **Issue:** The hex check uses `is_ascii_hexdigit()`, which accepts uppercase.
  Bundle docs (`bundle.rs` and `error.rs`) and the canonical `blob_path`
  layout both stipulate lowercase. A manifest with uppercase `payload.sha256`
  is validated, then emitted verbatim into the tar via
  `pkg_format::canonical_bytes`, while the corresponding `data/...` blob path
  is lowercase (`hex::encode` always emits lowercase). The bundle is therefore
  internally inconsistent in a way that round-trip readers may or may not
  catch.
- **Fix:** reject uppercase at validation time, or normalize the manifest's
  hex to lowercase before serialization. Easier: reject. Likely belongs as a
  pkg-format invariant rather than a pkg-tar local check.
- **Severity:** bug -- silent emission of self-inconsistent bundles.

### pkg-tar: write_bundle silently includes orphan blobs

- **File:** `pkg-tar/src/write.rs`, fn `validate_closure`
- **Issue:** The writer checks every manifest-referenced sha is present in
  `closure.data_blobs`, but does not check the reverse. Unreferenced blobs in
  `data_blobs` are emitted into the tar without comment. This bloats bundles
  and lets a loosely-constructed `Closure` smuggle arbitrary bytes into a
  self-verifying bundle, which is the exact threat model `.pkgtar` is meant
  to close.
- **Fix:** either add an orphan-blob check (refuse to emit `data_blobs`
  entries not referenced by any manifest in the closure) or document the
  permissive behavior explicitly in `bundle.rs` so closure builders know they
  own the invariant.
- **Severity:** bug -- weakens the self-verifying-bundle guarantee.

### pkg-tar: read_bundle has no size, count, or zstd-ratio limits

- **File:** `pkg-tar/src/read.rs`, fn `read_bundle`
- **Issue:** Every tar entry is read into a `Vec<u8>` and stored in
  `manifest_bytes` / `blob_bytes` / `targets|snapshot|timestamp` before any
  bound checks. A hostile or malformed bundle can OOM the reader via a single
  oversized entry, a huge entry count, or a zstd bomb. The bundle is
  described as a cross-network artifact ("a bundle produced on one machine
  extracts and installs cleanly on another that has never seen the network")
  and is meant to be self-verifying -- but verification runs after
  allocation.
- **Fix:** add (a) per-entry size cap, (b) total decoded-size cap, (c) entry
  count cap, (d) cap zstd's `window_log_max` on the decoder. Sensible defaults
  belong in pkg-tar; let callers override for trusted producers.
- **Severity:** bug -- denial-of-service on the receiving end of a hostile
  bundle.

### pkg-tar: extract_to_repo is not atomic across mid-commit failures

- **File:** `pkg-tar/src/read.rs`, fn `BundleReader::extract_to_repo` /
  `CleanupGuard::commit_all`
- **Issue:** Doc claims "on I/O failure mid-extract every staged tmp is
  unlinked and `dest` retains only files that were already there before the
  call." Actually true only for *pre-commit* failures. Once `commit_all` is
  iterating renames, an error mid-loop leaves the already-renamed files in
  place; only the remaining tmps are unlinked by Drop. The `self.armed` flag
  is only cleared after the whole loop succeeds, but rollback has no way to
  rename committed-finals back. Result: partial extracts can become visible
  in `dest` after a documented-atomic call.
- **Fix:** either (a) stage the whole bundle into a single tmp subdir under
  `dest` and rename that subdir into place at the end -- but only one entry
  is atomic per `rename(2)`, so this still tears across multiple top-level
  targets unless the bundle uses a single common root, or (b) relax the doc
  claim to "atomic before the first rename; partial after that, callers
  should restage on error."
- **Severity:** bug (doc/code drift on a safety-critical claim).

### pkg-payload: manifest CurDir components vs normalized tar paths mismatch

- **Files:** `pkg-payload/src/path.rs`, `pkg-payload/src/reader.rs`
- **Issue:** `normalize_tar_path` strips `Component::CurDir` (skips `.`
  segments). `manifest_to_relative` accepts `CurDir` without stripping. The
  reader keys `seen` by the *normalized tar path* and then checks completeness
  via `manifest_to_relative`. Result: a manifest entry whose path contains a
  `.` component (e.g. `/foo/./bar`) is matched to its tar entry by the
  `by_path` lookup (which is keyed by raw `fe.path()`), then `seen.insert`
  stores the normalized form `foo/bar`, then the completeness check looks for
  `foo/./bar` in `seen` -- and reports `MissingTarEntry`. Extraction fails on
  a perfectly valid manifest.
- **Fix:** normalize both directions through the same function, or have
  `manifest_to_relative` reject `CurDir` (cleanest: a well-formed manifest path
  should not contain `.`).
- **Severity:** latent bug -- triggers whenever a manifest contains a `.`
  segment. Whether pkg-format produces such manifests today is what makes this
  latent rather than active.

### pkg-payload: outer-payload SHA-256 authenticates only a prefix

- **File:** `pkg-payload/src/reader.rs`, fn `process`
- **Issue:** The read chain is `R -> OuterHasher -> zstd Decoder -> tar::Archive`.
  The tar reader stops at its trailing zero blocks; the zstd decoder stops at
  its frame end. Neither drains the underlying reader to EOF. Bytes appended to
  the wire payload *after* the zstd frame never reach `OuterHasher` and so are
  not covered by `manifest.payload.sha256`. The trailing length is also not
  necessarily checked: `OuterSizeMismatch` catches only the case where the
  hashed prefix length differs from the manifest declared size. A producer (or
  attacker) emitting `zstd(tar) || trailer_of_matching_length` can substitute
  arbitrary trailing bytes that the hash never covers.
- **Fix:** after `decoder.finish()`, explicitly drain the unwrapped reader
  (e.g. `std::io::copy(&mut outer, &mut std::io::sink())`) so the hasher
  observes every byte, then verify count and digest. Treat any trailing bytes
  as `OuterSizeMismatch`.
- **Severity:** bug -- weakens the payload-integrity guarantee on which
  install-time verification relies.

### pkg-payload: extract_regular fails on leftover tmp; symlink/hardlink silently overwrites

- **File:** `pkg-payload/src/reader.rs`
- **Issue:** Three asymmetric tmp policies for the same `extract_to` call:
  - `extract_regular`: `OpenOptions::create_new(true)` -- fails on existing tmp.
  - `extract_symlink`: `let _ = std::fs::remove_file(&tmp);` then `symlink`.
  - `extract_hardlink`: `let _ = std::fs::remove_file(&tmp);` then `hard_link`.
  A crashed prior extraction leaves stale tmps; a re-extract then fails on
  regular files (because `create_new` errors with EEXIST) but silently
  overwrites stale tmps for symlinks and hardlinks. The asymmetry has no
  documented justification.
- **Fix:** pick one policy. `create_new` for all three is the safer default
  (a stale tmp signals operator intervention; failing loudly beats silent
  overwrite). The CleanupGuard should also be responsible for sweeping stale
  tmps under `dest` at the start of `extract_to`, OR document that callers
  must clean up before re-extracting.
- **Severity:** bug -- inconsistent error behavior on retry, and the
  symlink/hardlink paths silently trample tmp state that could belong to
  another extraction.
