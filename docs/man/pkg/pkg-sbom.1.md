% PKG-SBOM(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-sbom - emit a software bill of materials for the installed set

# SYNOPSIS

`pkg sbom` [`--format`=*FORMAT*] [`--output`=*PATH*] [`--name`=*NAME*]

# DESCRIPTION

Writes what is installed as an SBOM, in the formats an auditor's tooling
ingests: SPDX 2.3 JSON, CycloneDX 1.6 JSON, or both.

The component list is not discovered. It is the installed set as pkg-state(5)
holds it, and every field in the document traces to a manifest the build
emitted and the repository signed. Nothing scans the filesystem, which is the
whole difference between an SBOM the build can stand behind and one
reconstructed from a finished binary; the document says which it is.

Output goes to standard output by default, because this is a report: pipe it
into `jq`, into a scanner, or into a file. The companion is pkg-compose(1)
`--sbom`, which writes the same document beside a composed artifact from the
closure that produced it -- and, on a build the dispatcher runs, publishes it
into the image store next to the image and its signature.

## What the projection guarantees

`Identity`
:   A component is named *name*`/`*subpkg* and carries the package URL
    `pkg:rpm/ur/`*name*`@`*version*`-`*release*`?arch=`*arch*`&subpkg=`*subpkg*.
    A scanner matching *name*`@`*version* matches it without knowing that Ur
    splits a build into subpackages; the `subpkg` qualifier is what keeps six
    subpackages of one build from collapsing into one component, since each is
    a distinct artifact with a distinct payload.

`Hash`
:   The payload blob's SHA-256 -- the artifact's own hash. Not a digest of a
    file list, and not recomputed from the installed tree.

`Licence`
:   The declared expression, verbatim. SPDX `licenseConcluded` is always
    `NOASSERTION`: concluding a licence is an act of review, and this tool has
    performed none. Every `LicenseRef-` is declared in
    `hasExtractedLicensingInfos` with `NOASSERTION` text, because a document
    that references a ref it never defines is not valid SPDX. See
    pkg-license(1) for what those refs are.

`Dependencies`
:   From the installed capability graph: what requires a soname something else
    provides. SPDX `DEPENDS_ON`, CycloneDX `dependencies`.

`Unknowns`
:   Stated rather than omitted. A field with no answer carries an explicit
    `NOASSERTION` -- an absent field says nothing at all, and the difference
    matters to whoever has to act on the document.

## Reproducibility

The document identifier derives from a content hash of the component set, not
from a random UUID, and the timestamp comes from `SOURCE_DATE_EPOCH` when it is
set. The same set therefore renders the same bytes, which is what makes a
document worth signing, diffing or republishing: a signature over something
that does not reproduce proves who emitted it, not what it says.

With `SOURCE_DATE_EPOCH` unset, a report of a live system uses the current time
-- it is describing now -- while the composed-artifact sidecar pins the epoch,
because it has to reproduce alongside the artifact it ships with.

# OPTIONS

`--format=`*FORMAT*
:   `spdx` (the default, and the procurement and regulatory ask) or `cyclonedx`
    (what the vulnerability tooling speaks, and where VEX statements will go).
    Repeatable, or comma-separated. Both render from one model, so they cannot
    disagree about what is installed.

    Two formats cannot share one stream; pass `--output` to write both.

`--output=`*PATH*
:   Write to *PATH* instead of standard output. With one format the path is
    taken literally. With two it is a base name, and each document takes its
    own extension (`.spdx.json`, `.cdx.json`).

`--name=`*NAME*
:   What the document calls its subject. There is nothing pkg can read off a
    machine that is not a guess -- a hostname moves, a machine-id is not public
    -- so this is the operator's to state. The default claims nothing beyond
    what it is.

All global options apply; see pkg(1). `--json` does not change the document:
the formats are the schema, and the only thing it silences is the list of
written paths.

# EXAMPLES

## The installed system, to standard output

    pkg sbom

## Both formats, as a pair of files

    pkg sbom --format spdx,cyclonedx --output /srv/sbom/host

## Every component and its licence

    pkg sbom | jq -r '.packages[] | "\(.name)\t\(.licenseDeclared)"'

## Every package URL, for a scanner that takes a list

    pkg sbom --format cyclonedx | jq -r '.components[].purl'

## What a composed image contains, without booting it

    pkg compose --composition desktop.toml --sbom spdx
    jq '.packages | length' desktop.img.spdx.json

## Diff two machines by component set

    pkg sbom --format cyclonedx | jq -r '.components[].purl' | sort > a
    ssh other pkg sbom --format cyclonedx | jq -r '.components[].purl' | sort > b
    diff a b

## Confirm a document reproduces

    SOURCE_DATE_EPOCH=1 pkg sbom > a.json
    SOURCE_DATE_EPOCH=1 pkg sbom > b.json
    cmp a.json b.json

# EXIT STATUS

`0`
:   The document was written.

`1`
:   Two formats with no `--output`; an unknown format; the state could not be
    read; a file could not be written.

# FILES

`/var/lib/pkg/installed/`
:   The manifests every component is projected from.

# NOTES

What this document does *not* yet carry, all of it recorded in
*docs/design/sbom.md*:

No per-component pointer back to its build attestation. That pointer is the
thing standard SBOM formats cannot express and this project can -- follow it
and reproduce the component offline -- but it lives in a repository-side stub
rather than in the manifest, so it is a fetch per component rather than a
projection. The payload digest is the anchor it would be reached through.

No signature of its own. The bytes reproduce, which is the prerequisite;
signing them is its own step with its own key. A document the dispatcher
publishes into the image store is covered by that build's *image.json.sig* --
it is hashed into *image.json* like every other published file -- but one
written by hand beside a local compose is not signed by anything.

No upstream supplier. `originator` is `NOASSERTION` because a manifest names
the Ur package, not the upstream project -- the same missing field the CVE
match key needs, to be solved once.

No per-file detail: `filesAnalyzed` is false, which is what makes the absent
`packageVerificationCode` correct rather than missing.

# SEE ALSO

pkg(1), pkg-license(1), pkg-compose(1), pkg-list(1), pkg-state(5)

*docs/design/sbom.md*, *docs/design/composition.md*
