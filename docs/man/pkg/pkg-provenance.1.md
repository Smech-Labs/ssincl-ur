% PKG-PROVENANCE(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-provenance - verify, reproduce, or fetch the sources of a published build

# SYNOPSIS

`pkg provenance verify` *target* [`--trust-key` *HEX*]...

`pkg provenance rebuild` *target* [`--recipe` *DIR*] [`--work` *DIR*]
[`--keep`] [`--license-corpus` *DIR*]

`pkg provenance download-sources` *target* `--out` *DIR*

# DESCRIPTION

Every published build carries a signed *buildroot-attestation record* that pins
what went into it: the exact buildroot inputs, the upstream sources and their
signature attestations, the recipe, and the outputs it produced. These three
subcommands read that record.

*target* is either:

**an installed package NAME**
:   Its current build's manifest is located in `--repo` from the installed
    version-release.

**a PATH to a published manifest**
:   Any *pkg-meta* in a repository tree.

Either way, the sibling *provenance.toml* stub beside the manifest points at
the signed record, and input repositories resolve as siblings of `--repo`.

The manifest is the anchor, so it is checked before the record is read: its own
signature must verify, and for an installed NAME it must be byte-identical to
the installed manifest; for a PATH its signer must be a key an installed
package is signed with, or one named with `--trust-key`. The record must be
signed by that same key -- a repository signs its packages and their records
with one key -- and a record from any other signer is refused.

`--trust-key` *HEX*
:   Repeatable, on all three subcommands. Another key a manifest given by PATH
    may be signed with.

# pkg provenance verify

Verifies the record without rebuilding anything:

- the record's signature, and who signed it;

- that the record's outputs bind to this package;

- that every pinned input is present in the repository and hash-intact --
  reproduction-completeness, which is what makes an offline rebuild possible at
  all;

- each upstream source, with its pin-time signature attestation: which key
  verified it, and when it was signed.

    verified gzip/bin 1.13-4.x86_64
      record         9f2c1a...
      signed_by      3a7f...c2e1
      buildroot      Buildroot-3.3
      output bound   yes
      inputs         214 present + hash-intact
      sources        1 (1 signature-verified)
        main         b41c8e...  gpg 8A1F9A6C (created 2023-08-19)

A source with no attestation reads `unsigned` instead. That is a fact about the
upstream project, recorded at pin time, not a verification failure.

# pkg provenance rebuild

Reproduces the build offline and diffs the result against the record.

It materializes the record's pinned input sysroot content-addressed, re-runs
the recipe build in the sandbox, and compares the rebuilt payload hashes
against the record's signed outputs. Each output lands in one of five buckets:

`ok`
:   Rebuilt byte-identically.

`MISSING`
:   The recipe did not re-emit this subpackage.

`EXTRA`
:   Rebuilt, but not in the attested outputs.

`UNVERIFIED`
:   The payload matched but the published manifest is absent.

`DIVERGED`
:   Rebuilt differently. The delta follows, with `-` for the attested artifact
    and `+` for this rebuild.

    rebuild REPRODUCED gzip 1.13 rel 4  (full-manifest)
      record         9f2c1a...
      signed_by      3a7f...c2e1
      buildroot      Buildroot-3.3
      outputs        4 matched, 0 diverged, 0 missing, 0 extra, 0 unverified (of 4)
        ok         gzip/bin
        ok         gzip/debug

The command exits non-zero when the rebuild diverged. That is the point: it is
a gate, not a report.

Rebuilding needs a sandbox with user namespaces. On a kernel without
`CONFIG_USER_NS`, the sandbox fails to start.

## Options

`--recipe` *DIR*
:   Recipe tree (a directory holding *recipe.toml* and its sidecars) whose
    name-version-release matches the record. Optional for a schema-5 record,
    which pins the recipe by content address and reads the bundle from the
    repository's *recipes/* store -- this flag overrides it. Required for older
    records, which carry no bundle.

`--work` *DIR*
:   Scratch directory for the materialized sysroot, source cache and build
    tree. Defaults to a disk-backed per-user directory under
    *$XDG_CACHE_HOME/pkg/rebuild* (else *~/.cache/pkg/rebuild*), removed on
    exit. Deliberately never `/tmp`, which is often a small tmpfs that a full
    sysroot would overflow. Point it at a large mount for big builds.

`--keep`
:   Keep the scratch tree after the run for inspection instead of removing it.
    The path is printed.

`--license-corpus` *DIR*
:   Fallback operator SPDX reference-text corpus, for schema-1 records that
    predate license-reference pinning. Schema-2 and later records carry their
    used license texts and assemble the corpus from the repository
    automatically, ignoring this flag.

# pkg provenance download-sources

Downloads the upstream source archives the package was built from, resolved via
the signed record and fetched from the repository's *sources/* store,
sha-verified.

`--out` *DIR*
:   Required. Directory to write into, created if absent. Each archive is
    written under its recipe source name, or under its sha256 on a name
    collision.

    downloaded 2 source(s) to /tmp/gzip-src
      main             b41c8e...  -> /tmp/gzip-src/main
      patches          7d02f9...  -> /tmp/gzip-src/patches

# EXAMPLES

## Auditing something installed

    pkg provenance verify openssl

## Auditing a published manifest by path

    pkg provenance verify \
        /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta

## Which key signed the record

    pkg --json provenance verify openssl | jq -r .signed_by

## Which buildroot it came from

    pkg --json provenance verify openssl | jq -r .buildroot_repo

## Are the upstream sources signature-verified

    pkg --json provenance verify openssl \
      | jq '{total: .sources_total, verified: .sources_signature_verified}'

And which ones are not:

    pkg --json provenance verify openssl \
      | jq -r '.sources[] | select(.verified_by == "") | .name'

## Auditing an entire set

    for p in $(pkg --json set show +console | jq -r '.expanded[]'); do
      pkg --json provenance verify "$p" 2>/dev/null \
        | jq -r '"\(.meta)\t\(.signed_by)"' || echo "NO RECORD $p"
    done

## Getting the sources

    pkg provenance download-sources gzip --out /tmp/gzip-src
    ls -l /tmp/gzip-src

## Sources for everything installed, for a compliance archive

    pkg --json list | jq -r '.packages[].name' | sort -u \
      | while read -r p; do
          pkg provenance download-sources "$p" --out "/srv/sources/$p" \
            2>/dev/null || echo "no record: $p"
        done

## Reproducing a build

    pkg provenance rebuild gzip

## Reproducing a large build somewhere with room

    pkg provenance rebuild linux-kernel-stable \
        --work /var/tmp/rebuild --keep

## Investigating a divergence

    pkg provenance rebuild openssl --keep

The scratch tree path is printed; the diverged outputs are listed with their
deltas, attested side as `-`, rebuilt side as `+`.

## Reproducing with a local recipe tree

    pkg provenance rebuild gzip --recipe /data/recipes/common/gzip

Needed for records older than schema 5, and useful for testing a recipe change
against a known-good record.

## Scripting a reproducibility sweep

    for p in $(pkg --json list | jq -r '.packages[].name' | sort -u); do
      if pkg --json provenance rebuild "$p" > "/tmp/rb-$p.json" 2>/dev/null; then
        echo "REPRODUCED $p"
      else
        echo "DIVERGED   $p"
        jq -r '.diverged[].output' "/tmp/rb-$p.json" 2>/dev/null
      fi
    done

## The complete audit of one package

    pkg verify-sig /data/repo/Common/pkgs/gzip/bin/1.13/4/x86_64/pkg-meta
    pkg provenance verify gzip
    pkg provenance rebuild gzip
    pkg verify gzip

In order: the manifest is intact; the record is signed, output-bound and its
inputs are complete; the build reproduces byte-identically from those inputs;
and the files on this machine match the manifest.

# JSON

`verify` emits `record`, `signed_by`, `output_bound`, `inputs_total`,
`inputs_verified`, `buildroot_repo`, `sources_total`,
`sources_signature_verified` and a `sources` array of {`name`, `sha256`,
`verified_by`, `key_fpr`, `sig_created`}.

`rebuild` emits `outputs_total`, `matched`, `diverged` (with per-output
`delta`), `missing`, `extra` and `unverified`.

`download-sources` emits `count` and a `sources` array of {name, sha256, path}.

# EXIT STATUS

`verify` exits 0 when the record verifies and every input is present and
hash-intact. `rebuild` exits 0 only when the rebuild reproduced; a divergence
is a non-zero exit. `download-sources` exits 0 when every archive was fetched
and sha-verified.

# SEE ALSO

pkg(1), pkg-build(1), pkg-verify-sig(1), pkg-verify(1), pkg-info(1),
pkg-repository-layout(7), pkg-chain(7)

*docs/design/buildroot-attestation.md*,
*docs/design/upstream-signature-attestation.md*, *docs/design/rebuilds.md*,
*docs/design/sbom.md*, *docs/design/trust.md*
