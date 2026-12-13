# Rolling sources, pins and the freeze tool

Status: `[source.rolling]` and `pin` are implemented in `autobuilder-core` (`rolling.rs`).
The freeze tool in section 5 is implemented in the `smech-freeze` crate (`cargo test -p smech-freeze`); the name is still Smech's to confirm.

## 1. Why

A rolling distribution should not need a person (or a regeneration run) to move every package to
the newest upstream release. A recipe can instead say where the releases are published, and the
build resolves the newest one. A stable distribution wants the opposite: fixed, reviewed bytes.
Both are the same recipe; a **pin** turns the first into the second.

Reproducibility is the accepted tradeoff of a rolling release. Two builds of an unpinned recipe on
different days can produce different packages. Every build still records the exact url and sha256
it used (section 4), so a rebuild can replay that record instead of the recipe.

## 2. Recipe syntax

```toml
[[source]]
name = "kio"
unpack_to = "."

[source.rolling]
steps = [
  { index = "https://download.kde.org/stable/frameworks/", suffix = "/" },
  { index = "https://download.kde.org/stable/frameworks/{1}/", prefix = "kio-", suffix = ".tar.xz" },
]
url = "https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz"
```

- `steps`: 1 to 4 index pages, read in order. Each step keeps the links shaped
  `<prefix><version><suffix>`, where a version is dot-separated numbers. The numerically newest wins
  (`6.20.1` beats `6.9.0`). `starts_with` further restricts it (`"{1}."` keeps one series).
  `{1}`..`{n}` in a later `index` or `starts_with` are the earlier steps' results.
- `url`: the download URL template. `{1}`..`{n}` are the steps' results; `{version}` is the last.
- There is no regex: matching is a prefix/suffix test on the index page's `href` values.
- A rolling source excludes `url`, `sha256` and `path` on the same `[[source]]`.
- `[recipe].version` is a placeholder (`rolling`). The resolved version is what the build reports.

## 3. Pins (implemented)

```toml
[source.rolling]
steps = [ ... ]
url = "..."
pin = ["6.20", "6.20.0"]      # one entry per step: the results to use instead of asking upstream
sha256 = "<64 hex>"           # optional: verify the download against this
```

- `pin` replaces the index lookups: the entries are used as `{1}`..`{n}`, so no index page is read.
  It must have exactly one entry per step, each a version.
- `sha256` is allowed only with `pin`. With it, a download that does not hash to it is an error and a
  cached copy is used without touching the network. Without it the pin fixes the version only.
- A pinned recipe is the stable-distribution form. Removing `pin` (and `sha256`) returns it to rolling.
- Every build prints the resolved pin (`pin = [...]` and `sha256 = "..."`) so it can be pasted in.

## 4. What a build records

The pipeline turns a rolling source into an ordinary pinned `Source` (`Remote` url + sha256) before
anything else sees it, so the unpacking step, the provenance record and any rebuild treat it exactly
like a recipe-pinned source. The archive lands in the content-addressed cache under its sha256.

Open work (not part of this change): the dispatcher decides "already built" from the recipe's
name-version-release; a rolling recipe has no version until it is resolved, so the dispatcher needs
a resolve-before-plan step.

## 5. The freeze tool (`smech-freeze`, optional)

Purpose: cut a stable snapshot by writing pins into rolling recipes, in one command, with no
recipe regeneration.

Name: `smech-freeze` (a Smech Labs tool; the final name is Smech's to confirm).

```
smech-freeze [--registry DIR] [--only NAME[,NAME...]] [--check] [--dry-run] [--thaw]
```

Behavior:

1. Walk the registry's recipes. For each recipe with a `[source.rolling]` and no `pin`, resolve the
   newest release exactly as a build does (`rolling::resolve`), download it into the cache and hash it.
2. Write `pin = [...]` and `sha256 = "..."` into that `[source.rolling]` table, keeping comments and
   key order (edit the TOML with `toml_edit`, not a re-serialize). Set `[recipe].version` to the pinned
   version so the recipe's N-V-R is real, and leave `release` alone.
3. Recipes that already have a `pin` are skipped unless `--refresh` is given; a recipe with no rolling
   source is never touched.
4. `--check` writes nothing and exits non-zero if any rolling recipe is unpinned (a CI gate for a stable
   branch). `--dry-run` prints what would change. `--thaw` removes `pin` and `sha256` again.
5. Failures are per recipe: an unreachable index or a hash mismatch is reported and skipped, never a
   partial write. Downloads are rate-limited and cached, so a re-run is cheap.
6. Output is a table (recipe, old pin, new pin) plus a summary count. Exit code 0 on success, 1 if any
   recipe failed, 2 for `--check` with unpinned recipes.

Tests to write with it: a local HTTP fixture serving two index pages and a tarball (as in
`rolling::tests`); freeze then `parse_recipe` round-trips; `--check` exit codes; `--thaw` restores the
original text byte for byte; comments and ordering survive.

Not in scope: choosing which versions to freeze (it always takes the newest at that moment) and
signing. A human reviews the resulting diff and commits it.

## 6. Rolling and pinned sources in `spk/`

`spk/sources` carries the same information (SPK-DIR.md, `spk/sources`):

```
Name: kio
Unpack-To: .
Rolling-Steps:
 https://download.kde.org/stable/frameworks/ suffix=/
 https://download.kde.org/stable/frameworks/{1}/ prefix=kio- suffix=.tar.xz
Rolling-Url: https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz
Pin: 6.20 6.20.0
Sha256: <64 hex>
```

`Pin` and `Sha256` are the stable form; leave them out to follow upstream. `smech-freeze` handles both
layouts. For an `spk/` package it adds `Pin:` and `Sha256:` to `spk/sources` and puts an entry on top
of `spk/changelog` (`<version>-1`), because the version of an `spk/` package lives in its changelog.
`--thaw` removes the two fields and adds a `rolling-N` entry; `spk/sources` returns to its original
text byte for byte, the changelog keeps the history. The entry needs a maintainer
(`--maintainer` or `$SPK_MAINTAINER`). `smechlint --stable` (and `spkg-buildpackage --stable`) refuses
rolling sources that are not pinned.
