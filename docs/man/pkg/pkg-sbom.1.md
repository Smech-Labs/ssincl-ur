% PKG-SBOM(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-sbom - emit a software bill of materials for the installed set

# SYNOPSIS

`pkg sbom` [`--format`=*FORMAT*]... [`--output`=*PATH*] [`--name`=*NAME*]
[`--sign-key`=*FILE*] [`--provenance`]

`pkg sbom` `--verify`=*DOCUMENT* `--trust-key`=*HEX*...

# DESCRIPTION

A software bill of materials, an SBOM, is the list of everything that's in a
system, written in a format someone else's tooling can read. Auditors ask for
them, procurement asks for them, and vulnerability scanners eat them. This
command writes one for the installed system, as SPDX 2.3 JSON, CycloneDX 1.6
JSON, or both.

## Where does the list come from?

Not from looking around. The component list is the installed set, exactly as
pkg-state(5) holds it, and every field in the document traces back to a
manifest the build emitted and the repository signed. Nothing scans the
filesystem.

That's the whole difference between an SBOM the build can stand behind and
one reconstructed from a finished binary after the fact. And the document
says which kind it is.

## Where does it go?

To standard output, by default, because it's a report: pipe it into `jq`,
into a scanner, or into a file.

Its sibling is pkg-compose(1) `--sbom`, which writes the same document next
to a composed artifact, from the closure that produced it. On a build the
dispatcher runs, that document is published into the image store, next to
the image and its signature.

## What does the document promise?

`Identity`
:   A component is named *name*`/`*subpkg* and carries the package URL
    `pkg:rpm/ur/`*name*`@`*version*`-`*release*`?arch=`*arch*`&subpkg=`*subpkg*.
    A scanner that matches on *name*`@`*version* finds it without knowing that
    Ur splits a build into subpackages. The `subpkg` qualifier is what keeps
    six subpackages of one build from collapsing into one component. Each is
    a separate artifact with its own payload.

`Hash`
:   The SHA-256 of the payload blob, the artifact's own hash. Not a digest of
    a file list, and not recomputed from the installed tree.

`License`
:   The declared expression, verbatim. SPDX `licenseConcluded` is always
    `NOASSERTION`: concluding a license is an act of review, and this tool
    hasn't reviewed anything. Every `LicenseRef-` is declared in
    `hasExtractedLicensingInfos` with `NOASSERTION` text, because a document
    that references a ref it never defines isn't valid SPDX. See
    pkg-license(1) for what those refs are.

`Dependencies`
:   From the installed capability graph: a component depends on another when
    it requires a soname, or a package, that the other provides. SPDX
    `DEPENDS_ON`, CycloneDX `dependencies`.

`Producer`
:   Two of them, because there are two. Whoever built and signed the package
    is its supplier, and that's identified by the key that signed it, not by
    a name. The key is in every component: an SPDX `comment` of `signed by
    ed25519 key `*hex*, a CycloneDX `ur:signer` property. The supplier is
    the repository whose root chain enrolled that key, named by the
    `supplier` and `canonical_url` of its pkg-repos.d(5) config: SPDX
    `supplier` (`Organization: `*supplier*, with the URL in the `comment`),
    CycloneDX `supplier.name` and `supplier.url`. A repository with no
    `supplier` is named by URL alone (`Organization: `*url*), and one with
    no `canonical_url` by the URL it's fetched from, which is a mirror's
    when it's fetched from a mirror. A key
    no configured repository vouches for, say one from a `pkg build` of your
    own, gets `NOASSERTION`. That's read from the root anchors in
    pkg-repos.d(5), the roots saved beside them, and the newer roots the
    last refresh of each repository walked to and kept under the state
    root. Every one of those is checked again, each signed by the one
    before it, starting from the anchor. Nothing is fetched, so a key a
    repository enrolled since this machine last refreshed it isn't known
    yet.

    The upstream project wrote what's in it, and it's identified by its homepage:
    SPDX `originator` (`Organization: `*homepage*) and CycloneDX
    `manufacturer.url`. A URL rather than a name, because anyone can write
    "The MAME Project", but https://mame.org/ is a domain someone holds and
    a certificate vouches for.

`Tool`
:   The program that wrote the document, and its version: SPDX
    `creationInfo.creators` carries `Tool: pkg-`*version*, CycloneDX
    `metadata.tools`. That's the writer of the document, not the builder of
    any component in it.

    The builder is a different tool, and `--provenance` names it. Each
    component's signed provenance record says which builder made it and
    which version (`dispatch 0.0.119`). SPDX gets one package per builder,
    related to each component it built by `BUILD_TOOL_OF`; CycloneDX gets
    `ur:builder` and `ur:builder-version` properties.

`Provenance`
:   With `--provenance`, a pointer from each component to the signed record
    of the build that made it, the record a rebuild starts from (see
    pkg-provenance(1)), at the repository's `canonical_url` when it has
    one. SPDX carries it as an `ur-provenance` external reference, CycloneDX
    as an `attestation` external reference with the record's SHA-256. That's the part no SBOM format can express on its own:
    follow it, and you can reproduce the component offline.

`Version`
:   The document's revision for its subject, a number that only goes up. For
    the installed system it's the number of the last committed transaction,
    the one pkg-history(1) shows, because nothing changes what's installed
    without one. For a composed artifact it's whatever `--sbom-version` said,
    and nothing at all if it said nothing. CycloneDX carries it as `version`.
    SPDX 2.3 has no field for it, so it's in the creation comment, and it's
    the subject package's `versionInfo` unless the subject has a release
    label. A composition's `version` is that label: see pkg-compose(1).

    The version isn't part of the document's identifier. Roll back to a set
    you had before and you get the old identifier with a newer version: the
    same document, stated again later.

`Signature`
:   With `--sign-key`, a detached signature beside each document, at
    *document*`.sig`. See "Who wrote it?" below.

`Unknowns`
:   Stated, never left out. A field with no answer carries an explicit
    `NOASSERTION`. An absent field says nothing at all, and that difference
    matters to whoever has to act on the document.

## Same system, same bytes

The document's identifier comes from a hash of the component set, not from a
random UUID. The timestamp comes from `SOURCE_DATE_EPOCH` when it's set, or
from `pkg compose --sbom-date`, which overrides it. So
the same set renders the same bytes, and that's what makes a document worth
signing, diffing or republishing. A signature over something that doesn't
reproduce proves who wrote it, not what it says.

With `SOURCE_DATE_EPOCH` unset, a report on a live system uses the current
time. It's describing now, after all. The sidecar next to a composed
artifact pins the epoch instead, because it has to reproduce along with the
artifact it ships with.

## Who wrote it?

A document says who wrote it, but anyone can write that. A signature is how
you prove it. So the author is the key: a signed document names
`ed25519:`*public key* as its author (SPDX `creators`, CycloneDX
`metadata.authors`), and an unsigned one names only the tool, because
nothing else about who ran it is known. A composition that names its
`supplier` (pkg-compose(1)) is authored by that organisation instead, with
the key beside it, in the SPDX creation comment and the CycloneDX
`ur:signing-key` property: the name says who, the key proves it. `--sign-key` signs each document with an Ed25519 key, the same
32-byte format pkg-keygen(1) makes, and writes *document*`.sig` beside it.
That's one line, the same shape as an image's *image.json.sig*:

    ed25519 <key id> <signature>

The key id is the first 16 hex digits of the SHA-256 of the public key. The
signature covers the document's exact bytes, wrapped in the DSSE
pre-authentication encoding with the format's media type
(`application/spdx+json`, `application/vnd.cyclonedx+json`). So a signature
over the SPDX document can't be passed off as one over the CycloneDX
document, and the same signature fits in a DSSE envelope unchanged. An OCI
image from pkg-compose(1) carries exactly that: the envelope is attached to
the image beside the SBOM, as a referrer of it.

`--verify` checks one. It reads *DOCUMENT* and *DOCUMENT*`.sig`, and accepts
the signature only if it was made by a key you passed with `--trust-key`.
The key comes from you, never from the file. A signature file can name any
key it likes.

Because the same set renders the same bytes, a signature on a reproducible
document means something: someone who recomposes the closure gets those
bytes, and the signature checks against them too.

# OPTIONS

`--format=`*FORMAT*
:   `spdx`, the default, and what procurement and regulators ask for. Or
    `cyclonedx` (also `cdx`), which is what vulnerability tooling speaks, and
    where VEX statements will go. Repeat it, or comma-separate it, for both.
    Both render from one model, so they can't disagree about what's
    installed.

    Two formats can't share one stream, so pass `--output` to write both.

`--output=`*PATH*
:   Write to *PATH* instead of standard output. With one format, the path is
    used as given. With two, it's a base name, and each document gets its own
    extension added (`.spdx.json`, `.cdx.json`). The paths written are
    printed.

`--name=`*NAME*
:   What the document calls its subject. There's nothing pkg can read off a
    machine that isn't a guess. A hostname moves, and a machine-id isn't
    public. So this is yours to say. The default, `installed-system`, claims
    nothing beyond what it is.

`--sign-key=`*FILE*
:   Sign each document written with the Ed25519 key in *FILE*, 32 raw bytes,
    the format pkg-keygen(1) writes. Your build key, at
    *$XDG_CONFIG_HOME/pkg/build.key*, will do. The signature goes to
    *document*`.sig`, and its path is printed with the others. Needs
    `--output`, since a signature is a file of its own.

`--provenance`
:   Also read each component's signed provenance record, from the configured
    repositories, cached under *~/.cache/pkg/provenance*. Only the record is
    checked: its signature, that the package's own key made it, and that it
    names this exact payload as an output. Not the reproduction walk
    `pkg provenance verify` does, which would take minutes per package.

`--verify=`*DOCUMENT*
:   Write nothing. Check *DOCUMENT* against the signature in
    *DOCUMENT*`.sig` instead. Needs `--trust-key`, and can't be combined with
    the options that write a document.

`--trust-key=`*HEX*
:   A public key, hex-encoded, that `--verify` accepts. Repeat it to accept
    any of several.

All global options apply; see pkg(1). `--json` doesn't change the document.
The formats are the schema. The only thing it silences is the list of
written paths.

# EXAMPLES

## The installed system, to standard output

    pkg sbom

## Both formats, as a pair of files

    pkg sbom --format spdx,cyclonedx --output /srv/sbom/host

- *Writes /srv/sbom/host.spdx.json and /srv/sbom/host.cdx.json*

## Every component and its license

    pkg sbom | jq -r '.packages[] | "\(.name)\t\(.licenseDeclared)"'

## Every package URL, for a scanner that takes a list

    pkg sbom --format cyclonedx | jq -r '.components[].purl'

## What's in a composed image, without booting it

    pkg compose --composition desktop.toml --sbom spdx
    jq '.packages | length' desktop.img.spdx.json

## How do two machines differ?

    pkg sbom --format cyclonedx | jq -r '.components[].purl' | sort > a
    ssh other pkg sbom --format cyclonedx | jq -r '.components[].purl' | sort > b
    diff a b

## Sign it, and check it somewhere else

    pkg sbom --format spdx,cyclonedx --output /srv/sbom/host \
        --sign-key ~/.config/pkg/build.key

- *Writes host.spdx.json, host.spdx.json.sig, host.cdx.json and
  host.cdx.json.sig*

    pkg sbom --verify /srv/sbom/host.spdx.json --trust-key 3a7f...c2e1

## Does it reproduce?

    SOURCE_DATE_EPOCH=1 pkg sbom > a.json
    SOURCE_DATE_EPOCH=1 pkg sbom > b.json
    cmp a.json b.json

# EXIT STATUS

`0`
:   The document was written.

`1`
:   Two formats with no `--output`, an unknown format, a key file that isn't
    32 bytes, a state that couldn't be read, or a file that couldn't be
    written. With `--verify`, a signature that's missing, malformed, by a key
    you didn't trust, or that doesn't match the document.

# FILES

`/var/lib/pkg/installed/`
:   The manifests every component is built from.

# NOTES

What this document does *not* carry yet. All of it is recorded in
*docs/design/sbom.md*.

No provenance unless you ask for it. The record lives on the repository,
not in the manifest, so naming the builder and pointing at the record is a
fetch per component. That's what `--provenance` does, and why it's not the
default: without it, this is an offline report. With it, a record that
won't fetch or doesn't verify leaves its component without either, and the
count is printed as a warning.

No signature unless you ask for one. Without `--sign-key`, a document you
write by hand isn't signed by anything. A document the dispatcher publishes
into the image store is covered by that build's *image.json.sig* either way,
since it's hashed into *image.json* like every other published file.

No upstream name, on purpose. The upstream is identified by its homepage,
not by a name, because a name is a string anyone can claim, and a domain
someone has to hold, with a certificate to show for it. A package with no
homepage, one the Ur Project wrote itself, has `originator` `NOASSERTION`.

No per-file detail. `filesAnalyzed` is false, and that's what makes the
absent `packageVerificationCode` correct rather than missing.

# SEE ALSO

pkg(1), pkg-license(1), pkg-compose(1), pkg-keygen(1), pkg-list(1),
pkg-provenance(1),
pkg-history(1), pkg-state(5)

*docs/design/sbom.md*, *docs/design/composition.md*
