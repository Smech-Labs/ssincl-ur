# fixed-point

**Layer:** Autobuilder (bootstrap)
**Status:** Stable, `api_stable = true`; consumed by `dispatcher` and `dispatch-tui`. See [`STATUS.toml`](../../fixed-point/STATUS.toml).

## Purpose

The manifest content-comparison rule that decides a bootstrap fixed
point: given the stage1 (`first`) and stage2 (`witness`) manifest sets of
a round, say whether every target in the buildroot subset was rebuilt
byte-identically. A passing comparison is what lets the dispatcher write
the signed `bootstrap-fixed-point` attestation and bless the round; a
failing one produces the divergence report and no attestation. The rule
itself is defined in [`docs/design/bootstrap-rebuild.md`](../design/bootstrap-rebuild.md)
("The fixed-point check", "Bootstrap attestation"); this crate is its one
implementation.

The comparison is content-only: payload SHA-256 plus the per-file map.
Signatures, provenance and every other operational field differ between
stages by design and are ignored. That is the difference from
`autobuilder_core::repro_delta`, which compares two builds under one key.

## Position in architecture

- **Depends on:** `pkg-format` (`Manifest`, `FileEntry`); `sha2`, `hex`.
  No unsafe code.
- **Depended on by:** `dispatcher` (round driver and attestation writer),
  `dispatch-tui` (the triple-double console check). Kept out of
  `dispatcher` so the console does not link tokio, axum and rusqlite.

## Public API surface

```rust
pub struct Coord { name, subpkg, version, release: u32, arch }   // Ord; Display "name/subpkg ver-rel arch"
impl Coord { pub fn of(m: &Manifest) -> Self; }

pub fn compare(first: &[Manifest], witness: &[Manifest]) -> FixedPoint;
pub fn delta(first: &Manifest, witness: &Manifest) -> Vec<String>;  // empty == content matches
pub fn files_root(m: &Manifest) -> String;                          // 64 lowercase hex

pub struct FixedPoint { pub total: usize, pub matched: usize, pub diverged: Vec<Divergence> }
impl FixedPoint { pub fn passed(&self) -> bool; pub fn fail_count(&self) -> usize;
                  pub fn report(&self) -> String; }                  // "" when passed

pub enum Divergence {
    MissingInWitness(Coord), ExtraInWitness(Coord),
    Content { coord: Coord, report: String },
    DuplicateInFirst(Coord), DuplicateInWitness(Coord),
}
impl Divergence { pub fn coord(&self) -> &Coord; }

pub struct Fingerprint { pub payload: String, pub files_root: String }
impl Fingerprint { pub fn of(m: &Manifest) -> Self; pub fn matches(&self, o: &Fingerprint) -> bool; }
```

## Key invariants

- **The key is the full coordinate.** `(name, subpkg, version, release,
  arch)`; a version or release bump is a `MissingInWitness` plus an
  `ExtraInWitness`, never a content divergence. `total` counts the union
  of both sides' coordinates.
- **No soft fail.** `passed()` is `diverged.is_empty()`. `diverged` is
  sorted by coordinate, one entry per coordinate.
- **Content equality.** Two manifests match iff their payload SHA-256 is
  equal and their per-file maps are equal. The per-file map is keyed by
  path; the token is the regular file's sha256, `-> <target>` for a
  symlink, `(dir)` for a directory. Mode, ownership and size are not in
  the map; they reach the comparison through the payload SHA-256.
  List order is not content.
- **`Fingerprint` agrees with `compare`.** Two fingerprints are equal
  exactly when `compare` would match the pair and `delta` is empty. Callers
  that fingerprint while reading (to avoid holding whole manifest sets)
  rely on this; `fingerprint_agrees_with_compare` and a proptest pin it.
- **Bounded reports.** `delta` caps at 50 lines plus an elision line;
  `report` shows at most 200 targets plus an elision line.

## Duplicates

- **Content-differing duplicate coordinate.** Two manifests on one side
  sharing a coordinate but differing in content (by `delta`) yield
  `DuplicateInFirst` or `DuplicateInWitness` and fail the round, since
  keeping either would leave the other unexamined. A coordinate
  duplicated on both sides reports once, as `DuplicateInFirst`.
- **Identical duplicate coordinate.** Tolerated and counted once: every
  byte of both copies is still compared, so nothing escapes the check.
  Signatures may differ between the copies. Pinned by
  `identical_duplicate_coordinate_is_tolerated`.
- **Duplicate path within one manifest.** `pkg-format`'s parser rejects
  it; for a hand-built `Manifest` the last entry wins in both `delta` and
  `files_root`. That is what is pinned, not a contract to build on.

## `files_root` is frozen

`files_root` is the per-target digest every bootstrap attestation
records. It is SHA-256 over the sorted per-file map, each entry framed as
`path NUL token LF`, hex-encoded lowercase. Golden vectors pin the exact
digests; the empty map hashes to the SHA-256 of the empty string.

The token alphabet is unambiguous only because `pkg-format` validates a
regular file's sha256 as hex. A regular file whose sha256 were the
literal `(dir)` or `-> t` would collide with a directory or a symlink at
the same path, in both `files_root` and `delta`; NUL or LF inside a path
or symlink target would shift the framing. These collisions are known,
pinned by `non_hex_sha256_collides_with_other_entry_kinds`, and kept,
because fixing them changes the digest. Any change to the tokens or the
framing invalidates every attestation already written: it needs a
versioned `files_root` with an attestation migration, and an update to
`bootstrap-rebuild.md` first.

## Callers

- **`dispatcher` round driver** (`dispatcher/src/round.rs`): once both
  stages are complete and stage1 is closed, `compare(stage1, stage2)`; a
  failed result becomes `RoundOutcome::Diverged` with `fail_count()` and
  `report()`, a passing one is handed to the attestation writer, which
  records `total`, `matched`, `fail_count()` and per-target `files_root`.
- **`dispatch-tui` compare** (`dispatch-tui/src/ops/compare.rs`): the
  read-only triple-double check over consecutive rounds' repo trees.
  It keys targets by `Coord`, fingerprints each manifest as it reads,
  compares fingerprints, and re-reads only a drifted pair to call `delta`
  for the per-file lines. Its own drift classes are its policy, not this
  crate's.
