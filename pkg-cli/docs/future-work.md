# pkg-cli future work

Concepts not yet built. Design sketches, not commitments. Each entry should
capture enough of the model to judge feasibility and avoid re-deriving it.

## `pkg snapshot` -- system snapshot export/import/diff

Capture an installed system's state, move it, compare it, and reconstruct it.

The installed system in the Ur Project is not a database; it is the tree of stripped
`.pkg-meta` manifests under the state root (default `/var/lib/pkg`, see
`pkg-state`). Each manifest is byte-identical to what was published, carries a
package-level `payload.sha256`, a per-file `sha256` over every regular file's
content, and its own `[signature]`. That property is what makes snapshots
cheap and self-describing: the state store already holds everything a snapshot
needs except the payload blobs themselves.

Identity is content, not N-V-R. `pkg-resolve`'s `Selected` keys equality on the
payload digest, never on version/release, because two repos can ship the same
N-V-R with different bytes. A snapshot model that keys on N-V-R alone is wrong.

### Three tiers

The tiers differ only in how much they carry, from a pointer to a sealed
archive. They share one import path: feed the captured set to the plan engine
as `Goal::Converge` targets and let `Plan::from_closure` re-plan without
re-resolving.

**Tier 1 -- Pins spec.** `name -> (version, release)`, or `Selected` tuples. A
desired-state pointer, indirected through repos. Reproduces a configuration on
a fresh machine from the same repo chain. Carries no content and no per-file
hashes, so it cannot be diffed on its own and cannot express
same-N-V-R-different-payload. This is a recipe for a system, not a picture of
one. (An earlier sketch mislabeled this "the thin snapshot"; it is not a
snapshot, it is a spec.)

**Tier 2 -- State snapshot (the true snapshot).** The `.pkg-meta` files
verbatim: every installed manifest, with both payload and per-file `sha256`,
signatures intact. Natural on-disk form is a canonically-ordered `tar` of the
state tree; the state tree *is* the snapshot. Properties that fall out for
free:

- Diffable without a repo. `snapshot diff A B` compares two manifest sets.
  Package-level change shows in `payload.sha256` (this catches
  same-N-V-R-different-content, which Tier 1 cannot); file-level change shows
  in per-file `sha256`.
- Verifiable offline. Per-file hashes are exactly what `pkg verify` checks
  against disk, so a snapshot doubles as an fsck baseline.
- Trust travels with it. Manifests are self-signed; no separate trust plumbing
  to re-import metadata.
- Small. Manifests are TOML; a 5000-package system is single-digit MB, not GB.
- Import fetches only the payload blobs missing on the target, pulled by digest
  from the repo/content store.

**Tier 3 -- Sealed bundle.** Tier 2 plus the payload `.pkg-data` blobs.
Offline-installable, GB-scale, self-contained. Overlaps heavily with
`pkg bundle create` (`.pkgtar` from a closure + TUF metadata); a sealed
snapshot should delegate to the existing bundle writer rather than invent a
second archive format.

### Reuse map

Almost nothing here is new machinery:

- Export payload = `State::list() -> Vec<Selected>` plus, for Tier 2, the
  manifest bytes verbatim.
- Import = `Goal::Converge(Selected)` into `Engine::plan`, then `print_plan`
  (identical to `install`/`upgrade` output), then `apply_with`.
  `pkg upgrade` is a near-complete template for the converge-the-installed-set
  loop.
- `Plan::from_closure` re-plans from a pinned closure without re-resolving --
  the deterministic-import primitive.

### Open decisions

- Archive canonicalization. Two snapshots of an identical system must be
  byte-equal, for `diff` and for signing the snapshot itself. Manifest bytes
  are already canonical, but tar member order, mtime, and framing must be
  pinned.
- Diff rendering for same-N-V-R-different-payload. This is the case pins cannot
  express and the reason Tier 2 exists over Tier 1; it should be a first-class
  row in `snapshot diff`, not a footnote.
- Closure completeness. Export must capture the full installed closure's
  digests, not just explicitly-requested names, or re-resolution against a
  different repo state can drift. `State::list()` enumerates every installed
  subpkg, so if "installed" already means the materialized closure this is
  satisfied; confirm against `docs/design/install.md` before fixing the format.
- Trust anchors for cross-machine Tier 1 import. The client refuses to fetch
  TUF roots over the metadata URL, so a Tier 1 spec moved to a new machine
  needs its `1.root.json` per repo carried out of band. Tiers 2 and 3 carry
  signed manifests and do not have this gap for metadata (only for fetching
  missing payloads).

## Update notification surface

`pkg check-update` reports, but nothing yet turns that into a signal a desktop
or a monitoring check notices without running the command. The intended shape
is a systemd timer (`Persistent=true`, so a machine that was asleep still
checks; `RandomizedDelaySec`, so a fleet does not stampede one repo server)
running the query and writing `/run/pkg/update-available.json`, which a motd
drop-in, an applet or a Nagios check reads as a plain file. Not a daemon and
not a D-Bus service: nothing needs a resident process, and the repo stays a
static tree with no push. The units are packaging, not pkg-cli code.

## Accepting a license at install time

`[license]` in pkg.toml is a report-time and install-time policy with no
interaction. Prompting before accepting a license, and the acceptance record
that remembers the answer, need a terminal and a decision record; they land
with the install-time gate rather than with `pkg license`.
