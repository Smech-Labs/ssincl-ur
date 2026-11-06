# sbom-core

**Layer:** Format & primitives
**Status:** Implementing; API not stable. See [`STATUS.toml`](../../sbom-core/STATUS.toml).

## Purpose

One in-memory model of a package set, rendered by two serializers:
SPDX 2.3 JSON and CycloneDX 1.6 JSON. Both formats render the same
`Document`, so they cannot disagree about what is installed. The design,
the determinism rules and the deliberate gaps are in
[`docs/design/sbom.md`](../design/sbom.md); this crate implements the
FromManifests generation only.

## Position in architecture

- **Depends on:** `pkg-sign` (Ed25519), `serde_json`, `sha2`, `hex`. No
  I/O, no unsafe code.
- **Depended on by:** `pkg-cli` (`pkg sbom` for the installed system,
  `pkg compose --sbom` for a composed artifact), `pkg-state` (uses
  `source_date_epoch` and `rfc3339` for history timestamps).

## Public API surface

```rust
pub enum Format { Spdx, CycloneDx }
impl Format {
    pub fn parse(s: &str) -> Option<Format>;       // "spdx" | "cyclonedx" | "cdx", any case
    pub fn extension(self) -> &'static str;        // "spdx.json" | "cdx.json"
    pub fn payload_type(self) -> &'static str;     // the media type a signature binds
    pub fn detect(body: &[u8]) -> Option<Format>;  // from the document's own header
    pub fn render(self, doc: &Document) -> String; // pretty JSON
}

pub struct Document {
    pub subject: Subject,        // InstalledSystem | Composition { kind }
    pub name: String,            // root path, image file name, host
    pub created: i64,            // epoch seconds from the caller, never the clock
    pub tool: Tool,              // { name, version } of the writer
    pub generation: Generation,  // FromManifests
    pub version: Option<u64>,    // the subject's revision; outside the content hash
    pub author: Option<String>,  // hex key the document is signed with
    pub components: Vec<Component>,
}
impl Document { pub fn canonicalize(&mut self); }

pub struct Component {
    pub name: String, pub subpkg: String, pub version: String,
    pub release: u32, pub arch: String,
    pub payload_sha256: String, pub payload_size: u64,
    pub license: String,       // [license] spdx, verbatim
    pub description: String,   // [meta], empty when unset
    pub homepage: String,      // [meta], empty when unset
    pub signer: String,        // hex Ed25519 key that signed the manifest
    pub supplier: Option<String>, // URL of the repo whose root enrolled `signer`
    pub attestation: Option<Attestation>, // builder, builder_version, record sha256 + url
    pub depends_on: Vec<usize>, // indices into Document::components
}

pub fn signing_input(format: Format, body: &[u8]) -> Vec<u8>; // DSSE PAE
pub fn sign(format: Format, body: &[u8], key: &PrivateKey) -> String; // "ed25519 <key id> <hex>\n"
pub fn verify(body: &[u8], sidecar: &str, trusted: &[PublicKey])
    -> Result<PublicKey, SignatureError>;
pub fn key_id(key: &PublicKey) -> String;   // first 16 hex of SHA-256 over the key
pub use pkg_sign::{PrivateKey, PublicKey};

pub fn source_date_epoch() -> Option<i64>;  // SOURCE_DATE_EPOCH, if it parses
pub fn rfc3339(epoch_secs: i64) -> String;  // UTC, "YYYY-MM-DDTHH:MM:SSZ"
```

## Key invariants

- **Identity.** A component is named `name/subpkg`, versioned
  `version-release`, and carries the PURL
  `pkg:rpm/ur/<name>@<ver>-<rel>?arch=<arch>&subpkg=<subpkg>` (the CVE
  pipeline's namespace). The subpkg qualifier keeps sibling subpackages
  of one build distinct. SPDX element ids are a sanitized N-V-R plus a
  12-hex digest of the PURL, since sanitizing is lossy; CycloneDX
  `bom-ref`s are the PURL.
- **Deterministic bytes.** `canonicalize` sorts components by
  (name, subpkg, version, release, arch) and remaps the edge indices,
  dropping out-of-range, self and duplicate edges. Callers canonicalize
  before rendering; `render` does not. The SPDX `documentNamespace` and
  the CycloneDX `serialNumber` (a version-8 UUID) derive from a content
  hash of the subject, name, tool name, generation and every component
  fact, not from the clock or the tool version, so recomposing the same
  set keeps its id. `created` is the caller's value. `version` stays out
  of the hash too: CycloneDX `version` (1 when `None`), SPDX subject
  `versionInfo` (`NOASSERTION` when `None`) and the creation comment.
- **Signature.** Ed25519 over the DSSE pre-authentication encoding of the
  rendered bytes under the format's media type, so the detached `.sig` and
  a DSSE envelope carry one signature and a signature cannot cross formats.
  `verify` detects the format from the body and accepts only a key the
  caller trusts.
- **Producer.** The supplier is the caller's `supplier` URL, the repo
  that vouches for `signer` (SPDX `supplier: Organization: <url>`,
  CycloneDX `supplier.url`; `NOASSERTION` / absent when `None`), and the
  signing key rides in every component (SPDX `comment`, CycloneDX
  `ur:signer`). The upstream is the `[meta] homepage`, as SPDX
  `originator: Organization: <homepage>` and CycloneDX `manufacturer.url`,
  and `NOASSERTION` / absent when the recipe set none.
- **Unknowns are explicit.** SPDX `downloadLocation`, `licenseConcluded`
  and `copyrightText` are `NOASSERTION`; an empty
  license is `NOASSERTION` in SPDX and omitted in CycloneDX.
  `licenseConcluded` is never filled: concluding is a review this tool
  has not performed.
- **Valid SPDX.** Every `LicenseRef-` a component names is declared in
  `hasExtractedLicensingInfos` with `extractedText: NOASSERTION`.
  `filesAnalyzed` is false, which is what makes the absent
  `packageVerificationCode` legal.
- **Graph shape.** SPDX: the document DESCRIBES a subject package that
  CONTAINS each component, plus DEPENDS_ON edges. CycloneDX: the subject
  is `metadata.component` (`operating-system`, `container` for `oci`,
  `device` for `image`), and every component gets a `dependencies` row,
  empty included, since an absent row is not a claim of none.

## Testing

Unit tests per serializer, `tests/document.rs` (render twice, shuffled
collection order), `tests/proptest.rs`, and byte goldens in
`tests/golden/` (`SBOM_BLESS=1` regenerates them).
