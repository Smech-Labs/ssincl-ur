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

### dispatcher: job timestamps (started_at / finished_at / duration_s) are never written

- **Files:** `dispatcher/src/state_sqlite.rs` (`update_job_state`),
  `dispatcher/src/executor.rs` (`update_job_state` call site),
  `dispatcher/src/scheduler_local.rs` (initial Job construction at
  lines 128-130 and 223-225).
- **Today:** `Job.started_at`, `Job.finished_at`, `Job.duration_s` are
  defined in the wire shape (`autobuilder-api/src/types.rs:173-178`,
  all `Option`, `skip_serializing_if = Option::is_none`) and the
  matching columns exist in the SQLite schema (`state_sqlite.rs:78-80`).
  Jobs are inserted with all three set to `None` and the only post-
  insert mutator is `update_job_state`, which writes the `state`
  column and nothing else. The wire fields therefore never appear on
  any job, fresh or historical, in either `/api/v1/jobs` (the list
  endpoint) or `/api/v1/jobs/{id}` (the detail endpoint).
  Verified against a running dispatcher with succeeded jobs: every
  payload is `{id, run_id, recipe, layer, state, artifacts}` -- no
  timestamp keys.
- **Downstream effect:** dispatch-web's #/builds list duration column,
  the job-detail "started / finished / duration" meta rows, and any
  other consumer that wants per-job timing all render `--`
  permanently. `Run.started_at` *is* populated, so wall-clock per
  invocation is recoverable from `/api/v1/runs`, but per-job timing is
  unavailable.
- **Fix shape:** extend `update_job_state` (or thread it through the
  executor's transition call site) so that pending->running stamps
  `started_at` and any terminal transition (succeeded / failed /
  cancelled / skipped) stamps `finished_at` plus `duration_s =
  finished_at - started_at`. The SQL changes are additive
  (`UPDATE jobs SET state = ?1, started_at = COALESCE(started_at, ?2)
  WHERE ...` and a symmetric finished-side update); no schema or wire
  change.
- **Severity:** bug -- the wire shape advertises these fields as
  optional, so a consumer can't distinguish "dispatcher hasn't
  populated it yet" from "in-flight, not started yet". Every consumer
  silently degrades to `--`.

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

### pkg-sign: PrivateKey::to_bytes strips Zeroize protection

- **File:** `pkg-sign/src/lib.rs`, fn `PrivateKey::to_bytes`
- **Issue:** Returns `[u8; 32]` by dereferencing `Zeroizing<[u8; 32]>`, so the
  caller receives raw key bytes with no zero-on-drop guarantee. The
  CLAUDE.md says key persistence is the caller's concern -- so callers will
  use this API -- but the API hands them a footgun. Once the bytes have
  escaped the Zeroize wrapper, every downstream copy (Vec push, String hex
  encode, function arg, struct field) silently retains key material in
  memory across drops.
- **Fix:** change the signature to `pub fn to_bytes(self) -> Zeroizing<[u8; 32]>`
  so the caller has to opt out of zeroize explicitly.
- **Severity:** bug -- security-relevant. Key material lingering in dropped
  memory is exactly what Zeroize is supposed to prevent.

### pkg-sign: generate() leaks raw key bytes on the stack

- **File:** `pkg-sign/src/lib.rs`, fn `generate`
- **Issue:** `let mut secret = [0u8; 32]; rand_core::OsRng.fill_bytes(&mut secret);`
  builds the key material in an unprotected local array, then hands a copy
  into `PrivateKey::from_bytes(secret)` (which wraps in Zeroizing). The
  *local* `secret` is dropped at function return without zeroing, so the raw
  bytes persist in the stack frame until overwritten by later activity.
- **Fix:** declare `let mut secret = Zeroizing::new([0u8; 32]);` and pass
  `*secret` into `PrivateKey::from_bytes` (the inner array is then memcpy'd
  into the new Zeroizing inside `from_bytes`, and the local Zeroizing zeroes
  on drop).
- **Severity:** bug -- security-relevant, smaller footprint than the
  to_bytes leak because the bytes only exist during `generate()`, but still
  a contract violation with the rest of the module.
