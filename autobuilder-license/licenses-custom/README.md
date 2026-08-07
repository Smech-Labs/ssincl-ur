# licenses-custom -- reference texts SPDX does not publish

Plain-text license bodies for licenses that have no SPDX identifier, one
file per id, named `LicenseRef-<idstring>.txt`. These are *not* compiled
into the crate: `make license-corpus` copies them alongside the official
SPDX texts into `<data-root>/license/reference/`, the single directory
that four consumers already read.

- `license-api` loads it into the tier-2 scan store, so the next scan of
  a package carrying one of these bodies matches it instead of queueing
  the file for review.
- The review UI's reference picker ranks and displays it, so a curator
  can compare a snippet against the real text and book the id.
- `autobuilder-core` (via `license_reference_dir`) pins the text into
  the repo's `license-refs/` store for any package whose discovered
  licenses include a non-bundled id -- the shipped attestation then
  carries the actual terms, not just a name.
- `pkg-cli provenance` resolves the pinned text back out of the repo.

## Adding one

1. Take the text **verbatim** from the upstream release whose tarball
   hash the recipe pins. Do not reflow, retype, or trim it.
2. Name it for the exact id already in use in this repo, if there is one
   -- grep the recipes and the published provenance first. A second
   spelling of the same license splits the corpus.
3. Version the id when upstream versions the license (`-0.95`): a new
   license revision is a different text and must be re-reviewed, not
   silently matched against the old body.
4. ASCII only, same as the rest of the workspace.

## Inventory

- `LicenseRef-NPSL-0.95.txt` -- Nmap Public Source License Version 0.95,
  verbatim from `nmap-7.991.tar.bz2`
  (`a5d507f29437bef3bedd4771ff9aaa8fc1c2a109ddba1f5b1cf12027456929be`),
  file `nmap-7.991/LICENSE`. Not an SPDX id; the id spelling matches the
  `license_hint` the nmap recipe has carried since 7.99.
