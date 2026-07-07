# SBOM emission (SPDX / CycloneDX)

Future work. Not yet built. This document parks the design so the work is
buildable when scheduled; nothing here ships today.

urlinux already holds provenance at a *deeper* fidelity than any standard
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

The CRA's SBOM subject is "the product placed on the market." In urlinux
that is the composed image (compose-fhs / compose-slice / compose-oci /
compose-disk), not an individual package. So the authoritative document is
*per-composition*. But it must be *assembled* from per-package pieces, never
recomputed by rescanning at compose time. Hence two tiers.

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

- SPDX `created` -> `SOURCE_DATE_EPOCH`, not wall clock.
- SPDX `documentNamespace` / CycloneDX `serialNumber` -> derived from the
  content hash of the closure, not a random UUID.
- CycloneDX `metadata.timestamp` -> `SOURCE_DATE_EPOCH`.
- Components canonically sorted (by purl / N-V-R) so the union is stable.

This fits the existing no-wall-clock build discipline.

## The escalation pointer (the differentiator inside a standard format)

Every component in the emitted SPDX/CycloneDX carries an `ExternalRef` /
property pointing back at its content-addressed attestation blob under
`provenance/`. A consumer reads the ordinary SBOM their tooling understands,
*and* can follow the pointer to reproduce the component offline. The format
is the handshake; the pointer is the proof no bolt-on SBOM carries. This is
what turns a Level-1 signed list into a Level-3 reproducible-provenance
graph.

## Format notes

Emit both from the one model. SPDX is the more common regulatory /
procurement ask (NTIA minimum elements); CycloneDX pairs better with the CVE
pipeline (autobuilder-cve / cve-mcp / cve-watcher) via VEX. Component
identity is the same N-V-R + SHA-256 the attestation pins; a `pkg:` PURL
namespace for urlinux packages needs to be chosen. Relationships come from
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
