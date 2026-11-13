# SBOM emission (SPDX / CycloneDX)

Future work. Not yet built. This document parks the design so the work is
buildable when scheduled; nothing here ships today.

The Ur Project already holds provenance at a *deeper* fidelity than any standard
SBOM format can express: a signed, content-addressed buildroot-attestation
DAG (see [`buildroot-attestation.md`](buildroot-attestation.md)) that pins
every build input by SHA-256 and lets a third party reproduce a package
offline, byte-for-byte. What it does not yet do is *project* that graph into
the interchange formats an auditor's tooling ingests -- SPDX (2.3 / 3.0) and
CycloneDX. `pkg-format`'s `spdx.rs` only validates license *expressions*; it
does not serialize a whole-image SBOM.

This is a projection problem, not a data problem. The hard part -- true,
complete, verifiable component and provenance data -- exists. Emitting
SPDX/CycloneDX is a lossy down-projection of a graph we already hold.

Adjacent documents:

- [`buildroot-attestation.md`](buildroot-attestation.md) -- the per-build
  content-hash DAG this projects from.
- [`composition.md`](composition.md) / [`images.md`](images.md) -- the
  composed product is the primary SBOM subject.
- [`repo.md`](repo.md) -- published-repo layout and TUF trust the
  per-package fragment inherits.
- [`format.md`](format.md) -- `pkg-meta` + the `provenance.toml` stub the
  fragment is derived from.

## What an SBOM describes: the product, i.e. the composition

The CRA's SBOM subject is "the product placed on the market." In the Ur Project
that is the composed image (compose-fhs / compose-slice / compose-oci /
compose-disk), not an individual package. So the authoritative document is
*per-composition*. But it must be *assembled* from per-package pieces, never
recomputed by rescanning at compose time. Hence two tiers.

## Minimum elements: the 2026 CISA baseline

The target is CISA's 2026 revision of the SBOM minimum elements, issued with
seventeen international partners, which supersedes the 2021 NTIA minimum
elements as the procurement and regulatory baseline. It keeps the 2021 seven
(supplier, component name, version, other unique identifiers, dependency
relationship, SBOM author, timestamp) and adds: component hash and hash
algorithm, licenses, generation context, tool name and version, SBOM format
and format version, SBOM version, and an SBOM author signature. It also
states completeness explicitly -- an SBOM covers all components including
transitive dependencies, with no fixed minimum depth -- and replaces the old
"known unknowns" with "explicitly identifying unknown information", which
distinguishes what the author does not know from what the author
deliberately withheld. Forks, derivation, and backports are out of scope
pending further standardization.

Most of the additions are free here, because they are projections of data the
attestation DAG already pins:

| Required element | Source in the Ur Project |
|---|---|
| supplier (producer) | the signing key in every component, and the repo whose root chain enrolled it, read offline: the pinned anchor, the roots saved before it, and the roots past it that this machine's last refresh walked and kept under `<state>/trust/`, each re-verified from the anchor and, at the rollback floor's version, against its recorded digest (`NOASSERTION` when none does, or when no refresh has seen the rotation yet). That repo is named by its config's `supplier` (the organisation, e.g. `The Ur Project`) and `canonical_url` (the public URL it is published at), never by the URL it was fetched from: a compose fetches from a mirror, and a mirror is not a producer. SPDX `supplier` is `Organization: <supplier>`, CycloneDX `supplier` carries `name` and `url`; a repo with no `supplier` is credited by URL alone, and one with no `canonical_url` by its fetch `url`, which `pkg compose` warns about; the upstream as `originator`, identified by `[meta] homepage` -- a held, certificate-backed domain is a stronger identity than a name string anyone can claim |
| component name, version | `pkg-meta` N-V-R plus subpkg |
| other unique identifiers | the `pkg:` PURL (namespace TBD) and the payload sha256 |
| dependency relationship | `compose-core::extract_closure` (Tier 2); `[[input]]` (build graph) |
| component hash and algorithm | `[[output]].payload_sha256`, sha256 |
| licenses | `[license]` in `pkg-meta`, per-file license data, `[[license_ref]]` |
| SBOM author, timestamp | the composition's `[composition] supplier` when it names one, with the signing key (`ed25519:<hex>`) beside it when signed; else the signing key alone, else the tool alone. The date is `pkg compose --sbom-date`, which the dispatcher sets to the release's cut time, else `SOURCE_DATE_EPOCH`; see below |
| format, format version | serializer constants |
| SBOM version | the subject's revision: the last pkg-state transaction for an installed system; for a composition, the format default, since its id already names its content; see below |
| generation context | build-time from the recipe; see below |
| tool name and version | the writer's own, in SPDX `creators` and CycloneDX `metadata.tools`; per component, with `--provenance`, the record's `builder` / `builder_version` (SPDX `BUILD_TOOL_OF`, CycloneDX `ur:builder`) |
| SBOM author signature | Tier 1 inherits repo signing; Tier 2 is signed by `sbom-core` when the caller hands it a key; see below |

Five of these need design that predates neither the format nor this baseline.

### SBOM version

The document id is a content hash, so it says *what* the document states but
not *when*, and the baseline wants a version that rises each time the SBOM for
one subject is updated. The version is the subject's revision, supplied by the
caller and kept out of the content hash like the clock: for an installed
system, the sequence number of the newest committed pkg-state transaction,
since nothing changes the installed set without one. A composition carries
none: its document id is a hash of what it states, so a recompose of the
same closure is the same document, not a revision of it, and a changed
closure is a new document. A per-build number such as a build counter or
the build's clock would make two builds of one closure differ in signed
bytes, which the reproducibility gate below forbids. `pkg compose
--sbom-version` remains for a caller with a revision that depends only on
the inputs.
Keeping it out of the hash gives the CycloneDX reading exactly: re-rendering
a set the subject held before keeps the serialNumber and carries the newer
version. CycloneDX takes it as `version` (1 when absent, the format's
default for a new serial). SPDX 2.3 has no document version, so it is in the
creation comment, and is the subject package's `versionInfo` when the subject
has no release label.

### Subject identity and date

The product is not the file. A composition's `[composition] product`,
`supplier` and `version` name what is placed on the market: product
`Sandcastle`, supplier `The Ur Project`, release `2026.11.3`. The subject is
called `<product> <composition name>` (`Sandcastle live-usb`), with the
artifact's file name as SPDX `packageFileName`; its supplier is
`Organization: <supplier>`, and its version the release label. CycloneDX
carries the same as `metadata.component` and `metadata.supplier`. The
supplier is also the document's author, with the signing key beside it
(SPDX creation comment, CycloneDX `ur:signing-key`): the name says who, the
key proves it.

The release label is an emitted fact and is in the content hash. So a
re-release of an unchanged closure is a new document, which is true -- it is
a new release of the product -- while every rebuild within one release stays
byte-identical.

The date follows the release for the same reason. Packages carry no build
time and a build's wall clock differs per build, so the dispatcher records
when a release label was first composed (`released_at` in `image.json`,
carried forward from any retained build at the same label) and passes it as
`--sbom-date`. A composition with no `version` has no release, gets no date
from the dispatcher, and keeps `SOURCE_DATE_EPOCH`.

### Generation context

The field exists to separate an SBOM authored by the build that produced the
artifact from one reconstructed by scanning a finished binary. The Ur Project is the
strong case and should say so unambiguously: every component entry projects
from the signed attestation record emitted by the build that made those
bytes. Nothing is inferred from a scan of the composed image. The escalation
pointer (below) is what makes the claim checkable rather than asserted.

### Tool identity, which is not only an SBOM problem

The record's `env_fingerprint` hashes `pkg-build`'s canonical base env and
nothing else. The builder's *own version* is not pinned anywhere in the
record. Two consequences, and the second is the serious one:

1. The SBOM cannot truthfully fill "tool name and version" for a component's
   provenance, only for the SBOM writer.
2. A divergence report names no tool on either side, so an operator cannot
   tell tool skew from a genuine reproducibility failure. `pkg provenance
   rebuild` has already been revved in a way that changed replay semantics,
   and diagnosing it took a hand-run rebuild and an ELF section diff.

This is the schema-2 license-reference argument again: the builder is an
unpinned input that perturbs output. The fix is a builder-identity field on
the record, specified in
[`buildroot-attestation.md`](buildroot-attestation.md) "Builder identity";
`sbom-core` reads it for the per-component tool field and emits its own
name and version for the document-level one. They are different tools and
both are required.

### Signing the Tier-2 document

Tier 1 is generated inside repo-server at publish and inherits TUF trust.
Tier 2 is assembled by compose-core at compose time, outside the repo trust
root, with no key -- so the document regulation actually names, "the product
placed on the market", is the unsigned one. Because the document is
byte-reproducible (below), the signature covers a stable payload and a third
party who recomposes gets identical bytes and can check the identical
signature.

Sign once in `sbom-core`, over the same canonical bytes for every backend,
and vary only the envelope: a DSSE / in-toto envelope for compose-oci, which
the OCI 1.1 referrer path wants regardless, and a detached `.sig` sidecar for
compose-fhs / compose-slice / compose-disk. Recommended over signing each
backend's attached form separately, which would make the same document verify
differently depending on how it shipped.

The signed bytes are the DSSE pre-authentication encoding of the rendered
document under the format's media type (`application/spdx+json`,
`application/vnd.cyclonedx+json`), so the detached signature is the one a
DSSE envelope would carry, and a signature over one format cannot be replayed
onto the other. The detached sidecar is `<document>.sig`, one line in the
`image.json.sig` shape: `ed25519 <key id> <hex signature>`, the key id the
first 16 hex of SHA-256 over the public key. Verification takes its trusted
keys from the caller, never from the sidecar. The key is the caller's:
`pkg sbom --sign-key` and `pkg compose --sbom-sign-key` take a `pkg keygen`
key file. For compose-oci the document is an OCI 1.1 referrer of the image
(`artifactType` the format's media type, the document its one layer), and
with a key the DSSE envelope is a second referrer whose subject is the SBOM
referrer, the pattern cosign uses for signing a referrer. A scanner reading
SBOM referrers is handed the SBOM, not an envelope it would have to unwrap.

### Explicitly identifying unknown information

An unresolved value must serialize as an explicit `NOASSERTION` carrying a
reason, never be omitted and never be guessed. This bites in two live places:
a license the corpus did not identify (the `resolve_unknown` queue is real,
and an unidentified license must not silently vanish from the document), and
a source with no determinable upstream supplier. "Withheld" is a distinct
state from "unknown"; the Ur Project withholds nothing, so every unknown is a
genuine unknown and the emitted document should assert that rather than leave
it to inference.

## Two tiers

### Tier 1 -- per-package SBOM fragment (repo sidecar)

A deterministic projection of `pkg-meta` + the package's `provenance.toml`
stub (which points at the content-addressed attestation blob under
`provenance/`) + per-file license data, into a small SPDX/CycloneDX fragment
describing one N-V-R. Stored beside the provenance stub that already lives
at:

```
pkgs/<name>/<encoded subpkg>/<ver>/<rel>/<arch>/sbom.cdx.json   (and/or .spdx.json)
```

Generated at publish time in repo-server: it is a pure function of
already-published, already-signed inputs, so it inherits the same TUF trust
and is content-addressed like the attestation. This is the reusable,
cacheable, byte-reproducible unit.

### Tier 2 -- per-composition SBOM document (the deliverable)

`compose-core::extract_closure` already walks the exact install + upgrade
set -- that *is* the component list. A new projection step unions the Tier-1
fragments of exactly that closure into one document describing the image. No
rescan; a deterministic merge that provably matches what was installed.

## One shared crate: `sbom-core`

Both repo-server (Tier 1) and compose-core (Tier 2) call it. This applies the
compose-core lesson: projection logic that is "almost the same" in two places
must be factored, not copy-pasted. Inside: one internal model (the DAG
projection) with two serializers, SPDX and CycloneDX -- backend differences
live in serializer methods only, mirroring the composition-materializer
pattern.

## Emission surface differs only by composition backend

- **compose-fhs / compose-slice**: detached sidecar (`image.spdx.json`) plus
  an embedded copy under `/usr/share/sbom/` so the running system is
  self-describing.
- **compose-oci**: attach as an OCI 1.1 referrer (SPDX / in-toto attestation
  artifact) so `cosign` / `oras` / scanners discover it natively.
- **compose-disk**: embed under `/usr/share/sbom/` in the image plus a
  detached sidecar next to the `.img`.

## Reproducibility requirements (CI gate)

The SBOM itself must reproduce byte-for-byte, or it undercuts the provenance
story. The standard formats bake in nondeterminism that must be pinned:

- SPDX `created` -> `--sbom-date` (the release's cut time), else
  `SOURCE_DATE_EPOCH`, never wall clock.
- SPDX `documentNamespace` / CycloneDX `serialNumber` -> one hash shared by
  both formats, over a length-framed encoding of the whole document model
  (subject, name, product, release, supplier, tool name, generation context,
  author, and every component's every
  emitted field, with dependency edges as purls), not a random UUID. Only the
  id itself, the timestamps, the tool version and the SBOM version stay out,
  so recomposing the same closure keeps its id and any change to what is said
  changes it.
- CycloneDX `metadata.timestamp` -> the same date as SPDX `created`.
- Components canonically sorted (by purl / N-V-R) so the union is stable.

This fits the existing no-wall-clock build discipline, and it is what makes
the Tier-2 signature meaningful: a signature over a document that does not
reproduce proves only who emitted it, not what it says.

## The escalation pointer (the differentiator inside a standard format)

Every component in the emitted SPDX/CycloneDX carries an `ExternalRef` /
property pointing back at its content-addressed attestation blob under
`provenance/`. A consumer reads the ordinary SBOM their tooling understands,
*and* can follow the pointer to reproduce the component offline. The format
is the handshake; the pointer is the proof no bolt-on SBOM carries. This is
what turns a Level-1 signed list into a Level-3 reproducible-provenance
graph.

It is opt-in (`pkg sbom --provenance`, `pkg compose --sbom-provenance`),
because the stub lives in the repo and reading it is a fetch per component.
Only the record is checked -- blob hash, round-trip, signature by the
package's own key, and output binding to the exact payload -- not the
reproduction-completeness walk, which would make a whole-system document
cost minutes per package. SPDX carries it as an `OTHER` / `ur-provenance`
external reference (the record URL under the repo's `canonical_url`, else
its fetch `url`, or `sha256:<hex>` for a local repo);
CycloneDX as an `attestation` external reference with the record hash, and
the hash again as `ur:provenance-sha256`. A record that does not fetch or
verify leaves its component without pointer or builder, counted in a
warning; the document is still written.

## Format notes

Emit both from the one model. SPDX is the more common regulatory /
procurement ask (the CISA minimum elements above); CycloneDX pairs better with the CVE
pipeline (autobuilder-cve / cve-mcp / cve-watcher) via VEX. Component
identity is the same N-V-R + SHA-256 the attestation pins; the `pkg:` PURL
namespace is `pkg:rpm/ur/<name>@<version>-<release>`, the same one the CVE
pipeline already emits. Relationships come from
the DAG (DESCRIBES / CONTAINS / GENERATED_FROM / build-tool), which is richer
than a typical flat SBOM.

## Rough scope when scheduled

- `sbom-core` crate: internal projection model + SPDX and CycloneDX
  serializers + reproducibility pinning + round-trip / golden-file tests.
- repo-server: Tier-1 fragment generation at publish, content-addressed,
  signed.
- compose-core: Tier-2 union step over the extracted closure.
- Per-backend attachment: sidecar (fhs/slice/disk), OCI referrer (oci).
- Choose the `pkg:` PURL namespace; wire the `provenance/` escalation ref.
- Tier-2 signing: one signer in `sbom-core`, DSSE envelope for oci, detached
  `.sig` for the others.
- `NOASSERTION`-with-reason for unresolved license / supplier, with a test
  that an unidentified license reaches the document rather than being dropped.

The builder-identity record field is *not* scoped here. It is an attestation
change with its own consumer (`pkg provenance rebuild`) and lands
independently of any SBOM work; this doc only consumes it.
