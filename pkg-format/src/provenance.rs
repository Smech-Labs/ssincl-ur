//! Per-build buildroot attestation record.
//!
//! A signed, content-addressed record of exactly which input artifacts
//! (pinned by payload + manifest sha256) formed one `pkg-build`
//! invocation's sysroot, plus the assembly facts (winning probe,
//! source-date epoch, canonical-env fingerprint, registry sha) a third
//! party needs to replay the build and verify it byte-for-byte.
//!
//! This module owns the record TYPES and their canonical serialization.
//! The dispatcher's worker assembles a [`Record`] from the hashed sysroot
//! input set + the build's outputs, signs the canonical body with the
//! stage key, and stores the signed blob content-addressed under
//! `provenance/<sha>` with a stub beside each output's pkg-meta; the
//! repo-server reads records back during GC-rooting + validation (which is
//! why these types live here, below both consumers, rather than in the
//! dispatcher). See `docs/design/buildroot-attestation.md`.
//!
//! Unlike the [`Manifest`](crate::Manifest) wire format (hand-rolled
//! parser + canonical writer), the `schema = 1` record is serde + `toml`:
//! deterministic via sorted `input`/`output` + fixed field order under the
//! workspace-pinned `toml`. The hand-rolled-canonical migration is tracked
//! for when the format stabilizes / folds into the pkg-meta embed.

use serde::{Deserialize, Serialize};

pub const KIND: &str = "buildroot-attestation";
pub const SCHEMA: u32 = 7;

/// One artifact installed into the build sysroot, pinned by content
/// hash. `payload_sha256` is the replay key (it distinguishes two
/// builds of the same N-V-R with different content); `manifest_sha256`
/// pins the input's signed source metadata, not just its payload bytes.
/// `origin` is the provisioning pass that installed it -- `floor`,
/// `build_dep`, `host_only`, or `probe_tool` -- which is non-redundant
/// with `repo` (the resolved stage repo the bytes came from).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputRef {
    pub repo: String,
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub payload_sha256: String,
    pub manifest_sha256: String,
    pub file_count: usize,
    pub origin: String,
}

/// One artifact this build produced. Binds inputs -> outputs: a verifier
/// confirms the package it holds appears here before trusting the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputRef {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub payload_sha256: String,
}

/// One upstream source archive this build consumed (schema 3), pinned by
/// content hash. The `sha256` is the recipe `[[source]].sha256` and doubles
/// as the content address of the published `sources/<sha>` blob, so a
/// consumer resolving a package's provenance can fetch the exact source it
/// was built from (offline repro, GPL corresponding-source). `name` is the
/// recipe's logical source name (e.g. `main`). Only remote-fetched sources
/// appear here; in-tree recipe files are not published to `sources/`.
///
/// `spdx` is the built package's license expression, carried here so the
/// source store's GC can classify a source's retention window (copyleft ->
/// long, else -> short) even after every package built from it is gone (see
/// `docs/design/repo.md` "Sources tree"). Empty on records that predate the
/// field; a classifier treats empty/unparseable as the short (non-copyleft)
/// window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEntry {
    pub name: String,
    pub sha256: String,
    ///
    /// Skip-serialized when empty, for the reason [`Header::published`]
    /// documents: a schema-3 record written before this field existed has no
    /// such line, and re-serializing one into it breaks the byte equality
    /// `verify` requires. Empty already means "absent" here -- the GC
    /// classifier reads empty and unparseable alike as the short window.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spdx: String,
    /// Schema 4: pin-time upstream signature attestation for this source.
    /// Set only when designer verified this source's detached signature
    /// against its `upstream-key.asc` at pin time (the fact is carried to
    /// the dispatcher on the build job, out of designer's journal). The
    /// build path never re-verifies -- re-checking a signature reads the
    /// wall clock for key expiry and would break hermetic offline rebuild.
    /// All three fields skip-serialize when empty/absent, so a source with
    /// no attestation -- and every schema<4 record -- keeps byte-identical
    /// canonical bytes (the record is signed, so this must hold). See
    /// docs/design/upstream-signature-attestation.md.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verified_by: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_fpr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_created: Option<String>,
}

/// One operator SPDX reference text this build used to identify a license
/// (schema 2). Pins the *used subset* of the license corpus -- only the
/// texts that identified one of this build's own licenses, not the corpus
/// wholesale (which would invalidate every attestation on any unrelated
/// license addition). Templates bundled into `autobuilder-license` are
/// excluded: they are already pinned by the toolchain behind
/// `env_fingerprint`. The reference text is stored content-addressed under
/// `license-refs/<sha>`; a verifier writes it back to `<spdx>.txt` in a
/// scratch corpus. See `docs/design/buildroot-attestation.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseRef {
    pub spdx: String,
    pub sha256: String,
}

/// The `[buildroot]` header: identity + assembly facts. Policy fields
/// (`winning_probe`) are audit-only; replay installs the pinned `input`
/// set, not our floor resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub kind: String,
    pub schema: u32,
    pub build_id: String,
    pub registry: String,
    pub registry_sha: String,
    pub buildroot_repo: String,
    pub source_date_epoch: u64,
    /// Wall-clock publish time (unix epoch seconds) -- distinct from
    /// `source_date_epoch`, which is the canonical/artificial epoch pinned for
    /// reproducibility. This is the real time the build was published, the
    /// anchor the source-store GC uses to age a retracted build's sources out
    /// of the retention window. Zero on records that predate the field (GC
    /// falls back to the record blob's mtime).
    ///
    /// Skip-serialized when zero, which is what makes a record written before
    /// this field existed round-trip. `pkg provenance verify` re-serializes a
    /// parsed record and requires byte equality with the stored blob, because
    /// the signature covers the re-serialization; without the skip, every such
    /// record gains a `published = 0` line it never had and fails that check,
    /// closed, unverifiable. Zero is not a publish time anyway -- it means
    /// "absent". `SourceEntry::spdx` had the identical defect and the
    /// identical fix; any field added here needs the same guard.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub published: u64,
    pub env_fingerprint: String,
    pub winning_probe: String,
    /// Schema 6: the tool tree that produced this record (`ur`). A stable
    /// identifier, not a version -- it names the producing implementation so a
    /// record from some other builder is distinguishable at a glance.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub builder: String,
    /// Schema 6: that tool tree's version -- `version_stamp::VERSION`, the
    /// release tag or `git describe` of the workspace that built this.
    /// `env_fingerprint` hashes pkg-build's canonical base env but not
    /// pkg-build itself, so without this the builder's own code is the one
    /// input present in every build that the record does not name. Diagnostic,
    /// not a replay gate: an operator reading a divergence uses it to tell tool
    /// skew from a genuine reproducibility failure, and `sbom-core` projects it
    /// into the per-component tool name/version the CISA minimum elements want.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub builder_version: String,
    /// Schema 6: sha256 (bare hex) of the `probes.toml` flag policy this build
    /// ran under -- `ProbePolicy::fingerprint()`. The policy file is per-distro
    /// and deliberately not in version control, so unlike the recipe and the
    /// sources there is no external record of what it said; the text is
    /// published content-addressed under `policies/<sha>` so this pins bytes a
    /// consumer can actually fetch rather than a hash they can only compare.
    ///
    /// Schema 7 pins every policy, the compiled-in default included. Schema 6
    /// left this empty for a builtin-equal policy on the grounds that its text
    /// was in version control at the recorded `builder_version`; that only held
    /// while `builder_version` named a rebuildable tree, and the default itself
    /// is not fixed -- a flag *reorder* alone changes `DW_AT_producer` and
    /// breaks byte equality. Empty is therefore legacy: the schema-6 meaning on
    /// a schema 1-6 record, and impossible on schema 7.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub probe_policy_sha256: String,
}

/// Serde guard for [`Header::published`]. A free function because
/// `skip_serializing_if` names a path, and it takes `&u64` for the same
/// reason.
fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// The `[recipe]` section: what was built, pinned to its registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeSection {
    pub name: String,
    pub version: String,
    pub release: u32,
    pub source_sha256: String,
    /// Schema 5: content address of the recipe bundle (a deterministic tar of
    /// the recipe tree) this build ran, stored under `recipes/<sha>`. Pins the
    /// build itself, so a rebuild needs no recipe tree handed to it -- it
    /// fetches the bundle by this sha. Absent on schema 1-4 records (parses as
    /// `None` via `serde(default)`); skipped when `None` so older records
    /// byte-preserve their canonical bytes, which the record signature covers.
    /// See `docs/design/buildroot-attestation.md` "Recipe bundle".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_bundle_sha256: Option<String>,
}

/// The `[signature]` block: the stage hot key over the record's
/// [`canonical_bytes`](Record::canonical_bytes) (the body without this
/// block). Same field shape as a pkg-meta signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub algorithm: String,
    pub public_key: String,
    pub value: String,
}

/// A full buildroot attestation. [`canonical_bytes`](Record::canonical_bytes)
/// is the body the stage key signs (and the verifier recomputes);
/// [`signed_bytes`](Record::signed_bytes) is the stored blob (body +
/// `[signature]`), whose sha256 is its content address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub buildroot: Header,
    pub recipe: RecipeSection,
    #[serde(default, rename = "input")]
    pub input: Vec<InputRef>,
    #[serde(default, rename = "output")]
    pub output: Vec<OutputRef>,
    /// Schema 3: the upstream source archives this build consumed, each
    /// published content-addressed under `sources/<sha>`. Absent on schema
    /// 1/2 records (parses as empty via `serde(default)`), so older records
    /// still round-trip; skipped when empty so a build with no remote source
    /// emits no `[[source]]` section.
    #[serde(default, rename = "source", skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceEntry>,
    /// Schema 2: operator license-reference texts this build used. Absent on
    /// schema-1 records (parses as empty via `serde(default)`), so older
    /// records still round-trip. Skipped when empty so a build with only
    /// bundled licenses emits no `[[license_ref]]` section at all.
    #[serde(default, rename = "license_ref", skip_serializing_if = "Vec::is_empty")]
    pub license_ref: Vec<LicenseRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

/// The unsigned discovery stub written beside each output's pkg-meta.
/// A pointer at the content-addressed record, no trust of its own --
/// trust flows through the record's signature and signed `[[output]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stub {
    pub provenance: StubBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StubBody {
    pub schema: u32,
    pub build_id: String,
    /// The record blob, as `sha256:<hex>`.
    pub record: String,
}

/// Serialize a stub pointing at `record` (a `sha256:<hex>` string).
pub fn stub_bytes(build_id: &str, record: &str) -> Vec<u8> {
    let stub = Stub {
        provenance: StubBody {
            schema: SCHEMA,
            build_id: build_id.to_string(),
            record: record.to_string(),
        },
    };
    toml::to_string(&stub)
        .expect("provenance stub serializes to TOML")
        .into_bytes()
}

impl StubBody {
    /// The bare 64-hex record sha the stub points at, with the
    /// `sha256:` prefix stripped. `None` if the prefix is absent.
    pub fn record_sha(&self) -> Option<&str> {
        self.record.strip_prefix("sha256:")
    }
}

/// Parse a stored record blob (canonical body + optional `[signature]`).
/// Lenient by design: consumers (repo-server GC/validate) treat a parse
/// failure as a malformed-record anomaly, not a hard error.
pub fn parse_record(s: &str) -> Result<Record, toml::de::Error> {
    toml::from_str(s)
}

/// Parse a provenance stub.
pub fn parse_stub(s: &str) -> Result<Stub, toml::de::Error> {
    toml::from_str(s)
}

fn input_key(i: &InputRef) -> (&str, &str, &str, &str, u32, &str) {
    (&i.repo, &i.name, &i.subpkg, &i.version, i.release, &i.arch)
}

fn output_key(o: &OutputRef) -> (&str, &str, &str, u32, &str) {
    (&o.name, &o.subpkg, &o.version, o.release, &o.arch)
}

impl Record {
    /// Deterministic copy: `input`/`output` sorted by their coordinate,
    /// struct field order fixed by declaration. Same logical record ->
    /// same bytes, regardless of the order passes assembled the inputs.
    fn sorted(&self) -> Record {
        let mut c = self.clone();
        c.input.sort_by(|a, b| input_key(a).cmp(&input_key(b)));
        c.output.sort_by(|a, b| output_key(a).cmp(&output_key(b)));
        c.sources
            .sort_by(|a, b| (&a.name, &a.sha256).cmp(&(&b.name, &b.sha256)));
        c.license_ref.sort_by(|a, b| a.spdx.cmp(&b.spdx));
        c
    }

    /// The canonical body WITHOUT the `[signature]` block: what the
    /// stage key signs, and what a verifier recomputes from the parsed
    /// record to check the signature. Independent of whether a signature
    /// is currently attached.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = self.sorted();
        c.signature = None;
        // All tables/arrays at the top level (no root scalars), so the
        // serializer cannot hit toml's "scalar after table" hazard.
        toml::to_string(&c)
            .expect("buildroot record serializes to TOML")
            .into_bytes()
    }

    /// The stored blob: the canonical body WITH the `[signature]` block
    /// appended. sha256 of these bytes is the record's content address.
    /// `signature` must be set; an unsigned record serializes the body
    /// only (callers sign before storing).
    pub fn signed_bytes(&self) -> Vec<u8> {
        toml::to_string(&self.sorted())
            .expect("buildroot record serializes to TOML")
            .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(repo: &str, name: &str, sub: &str, origin: &str) -> InputRef {
        InputRef {
            repo: repo.into(),
            name: name.into(),
            subpkg: sub.into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            payload_sha256: format!("{name}-{sub}-payload"),
            manifest_sha256: format!("{name}-{sub}-manifest"),
            file_count: 3,
            origin: origin.into(),
        }
    }

    fn output(sub: &str) -> OutputRef {
        OutputRef {
            name: "zstd".into(),
            subpkg: sub.into(),
            version: "1.5.7".into(),
            release: 13,
            arch: "x86_64".into(),
            payload_sha256: format!("zstd-{sub}-out"),
        }
    }

    fn record(inputs: Vec<InputRef>, outputs: Vec<OutputRef>) -> Record {
        Record {
            buildroot: Header {
                kind: KIND.into(),
                schema: SCHEMA,
                build_id: "01BUILD".into(),
                registry: "bootstrap".into(),
                registry_sha: "260bac0".into(),
                buildroot_repo: "bootstrap-stage4".into(),
                source_date_epoch: 1751155200,
                published: 1751200000,
                env_fingerprint: "sha256:envfp".into(),
                winning_probe: "make".into(),
                builder: "ur".into(),
                builder_version: "v0.3.1-42-gda5cbbe3".into(),
                probe_policy_sha256: "a".repeat(64),
            },
            recipe: RecipeSection {
                name: "zstd".into(),
                version: "1.5.7".into(),
                release: 13,
                source_sha256: "zstd-src".into(),
                recipe_bundle_sha256: None,
            },
            input: inputs,
            output: outputs,
            sources: Vec::new(),
            license_ref: Vec::new(),
            signature: None,
        }
    }

    /// The regression this field's guard exists for, and the shape every
    /// future schema addition has to pass.
    ///
    /// `pkg provenance verify` re-serializes a parsed record and demands byte
    /// equality with the stored blob -- the signature covers the
    /// re-serialization, so anything the parser drops would go unattested.
    /// A field that is `serde(default)` but NOT skip-serialized breaks that
    /// for every record written before it existed: the blob has no such line,
    /// the re-serialization invents one, the bytes differ and the record is
    /// refused, permanently. `published` shipped that way and made 23 of this
    /// host's 278 records unverifiable.
    #[test]
    fn a_record_written_before_published_existed_still_round_trips() {
        let with = record(vec![input("Base", "zstd", "bin", "floor")], vec![output("bin")]);
        let text = String::from_utf8(with.signed_bytes()).unwrap();
        assert!(text.contains("published = 1751200000"), "fixture must carry it: {text}");

        // Exactly what a pre-field blob looks like: the same canonical bytes
        // with that one line never written.
        let legacy: String = text
            .lines()
            .filter(|l| !l.starts_with("published = "))
            .map(|l| format!("{l}\n"))
            .collect();

        let parsed = parse_record(&legacy).expect("a pre-field record parses");
        assert_eq!(parsed.buildroot.published, 0, "absent reads as zero");
        assert_eq!(
            String::from_utf8(parsed.signed_bytes()).unwrap(),
            legacy,
            "re-serialization must reproduce the stored bytes, or verify refuses the record"
        );
    }

    /// The same defect in a second field, found because one real schema-3
    /// record still refused after `published` was guarded: a `[[source]]`
    /// written before `spdx` existed carries only name and sha256, and
    /// re-serializing it invented an `spdx = ""` line.
    #[test]
    fn a_source_written_before_spdx_existed_still_round_trips() {
        let mut r = record(vec![input("Base", "zstd", "bin", "floor")], vec![output("bin")]);
        r.sources = vec![SourceEntry {
            name: "zstd".into(),
            sha256: "f".repeat(64),
            spdx: "BSD-3-Clause".into(),
            verified_by: String::new(),
            key_fpr: String::new(),
            sig_created: None,
        }];
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        assert!(text.contains("spdx = \"BSD-3-Clause\""), "fixture must carry it: {text}");

        let legacy: String = text
            .lines()
            .filter(|l| !l.starts_with("spdx = "))
            .map(|l| format!("{l}\n"))
            .collect();
        let parsed = parse_record(&legacy).expect("a pre-spdx record parses");
        assert_eq!(parsed.sources[0].spdx, "", "absent reads as empty");
        assert_eq!(
            String::from_utf8(parsed.signed_bytes()).unwrap(),
            legacy,
            "re-serialization must reproduce the stored bytes"
        );
    }

    /// The other half: a record that HAS a publish time still writes it, so
    /// the guard cannot quietly drop real data.
    #[test]
    fn a_real_publish_time_is_still_serialized() {
        let r = record(vec![input("Base", "zstd", "bin", "floor")], vec![output("bin")]);
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        assert!(text.contains("published = 1751200000"), "{text}");
        let back = parse_record(&text).unwrap();
        assert_eq!(back.buildroot.published, 1751200000);
        assert_eq!(String::from_utf8(back.signed_bytes()).unwrap(), text);
    }

    fn sig() -> Signature {
        Signature {
            algorithm: "ed25519".into(),
            public_key: "ab".repeat(32),
            value: "cd".repeat(64),
        }
    }

    #[test]
    fn canonical_bytes_are_input_order_independent() {
        let a = record(
            vec![
                input("bootstrap-stage4", "xz", "dev", "build_dep"),
                input("bootstrap-stage4", "gcc", "bin", "floor"),
            ],
            vec![output("lib"), output("bin")],
        );
        // Same logical record, inputs + outputs assembled in a different
        // order: the canonical bytes must match.
        let b = record(
            vec![
                input("bootstrap-stage4", "gcc", "bin", "floor"),
                input("bootstrap-stage4", "xz", "dev", "build_dep"),
            ],
            vec![output("bin"), output("lib")],
        );
        assert_eq!(a.canonical_bytes(), b.canonical_bytes());
    }

    #[test]
    fn canonical_bytes_change_with_a_payload_hash() {
        let base = record(
            vec![input("bootstrap-stage4", "gcc", "bin", "floor")],
            vec![output("bin")],
        );
        let mut tampered = base.clone();
        tampered.input[0].payload_sha256 = "DIFFERENT".into();
        assert_ne!(base.canonical_bytes(), tampered.canonical_bytes());
    }

    #[test]
    fn canonical_bytes_round_trip_through_toml() {
        let r = record(
            vec![
                input("bootstrap-stage4", "xz", "dev", "build_dep"),
                input("bootstrap-stage4", "gcc", "bin", "floor"),
            ],
            vec![output("bin"), output("lib")],
        );
        let bytes = r.canonical_bytes();
        let parsed: Record = toml::from_str(std::str::from_utf8(&bytes).unwrap()).unwrap();
        // round-trip preserves the (sorted) sets and the header.
        assert_eq!(parsed.canonical_bytes(), bytes);
        assert_eq!(parsed.buildroot.kind, KIND);
        assert_eq!(parsed.input.len(), 2);
        assert_eq!(parsed.output.len(), 2);
    }

    #[test]
    fn canonical_body_is_signature_independent_and_signed_blob_adds_it() {
        let mut r = record(
            vec![input("bootstrap-stage4", "gcc", "bin", "floor")],
            vec![output("bin")],
        );
        let body = r.canonical_bytes();
        r.signature = Some(sig());
        // The body the stage key signs never changes when a signature is
        // attached; the stored blob is the body plus the [signature].
        assert_eq!(r.canonical_bytes(), body);
        let blob = r.signed_bytes();
        assert_ne!(blob, body);
        let s = String::from_utf8(blob).unwrap();
        assert!(s.contains("[signature]"), "{s}");
        assert!(s.starts_with(std::str::from_utf8(&body).unwrap()), "body is a prefix of the blob");
    }

    #[test]
    fn signed_blob_round_trips_and_a_verifier_recomputes_the_body() {
        let mut r = record(
            vec![
                input("bootstrap-stage4", "xz", "dev", "build_dep"),
                input("bootstrap-stage4", "gcc", "bin", "floor"),
            ],
            vec![output("bin"), output("lib")],
        );
        let body = r.canonical_bytes();
        r.signature = Some(sig());
        let blob = r.signed_bytes();
        let parsed: Record = toml::from_str(std::str::from_utf8(&blob).unwrap()).unwrap();
        assert_eq!(parsed.signature.as_ref().unwrap().value, sig().value);
        // A verifier strips the signature and recomputes the signed body.
        assert_eq!(parsed.canonical_bytes(), body);
    }

    // NOTE: the end-to-end "sign-the-worker's-way then verify" test lives
    // in the dispatcher (worker_pipeline tests) -- pkg-sign depends on
    // pkg-format, so it cannot be exercised here without a dependency cycle.

    #[test]
    fn stub_bytes_shape_and_round_trip() {
        let s = String::from_utf8(stub_bytes("01BUILD", "sha256:deadbeef")).unwrap();
        assert!(s.contains("[provenance]"), "{s}");
        assert!(s.contains("record = \"sha256:deadbeef\""), "{s}");
        let parsed: Stub = toml::from_str(&s).unwrap();
        assert_eq!(parsed.provenance.schema, SCHEMA);
        assert_eq!(parsed.provenance.build_id, "01BUILD");
        assert_eq!(parsed.provenance.record, "sha256:deadbeef");
    }

    #[test]
    fn parse_helpers_and_record_sha() {
        // parse_stub + record_sha strips the sha256: prefix.
        let stub = parse_stub(std::str::from_utf8(&stub_bytes("b", "sha256:abc123")).unwrap()).unwrap();
        assert_eq!(stub.provenance.record_sha(), Some("abc123"));
        let bare = StubBody { schema: SCHEMA, build_id: "b".into(), record: "abc123".into() };
        assert_eq!(bare.record_sha(), None, "no sha256: prefix -> None");

        // parse_record reads a signed blob and exposes its input shas.
        let mut r = record(
            vec![input("bootstrap-stage4", "gcc", "bin", "floor")],
            vec![output("bin")],
        );
        r.signature = Some(sig());
        let parsed = parse_record(std::str::from_utf8(&r.signed_bytes()).unwrap()).unwrap();
        assert_eq!(parsed.input[0].payload_sha256, "gcc-bin-payload");
        assert!(parse_record("not = valid = toml").is_err());
    }

    #[test]
    fn serialized_shape_has_the_expected_sections() {
        let r = record(
            vec![input("bootstrap-stage4", "gcc", "bin", "floor")],
            vec![output("bin")],
        );
        let s = String::from_utf8(r.canonical_bytes()).unwrap();
        assert!(s.contains("[buildroot]"), "{s}");
        assert!(s.contains("[recipe]"), "{s}");
        assert!(s.contains("[[input]]"), "{s}");
        assert!(s.contains("[[output]]"), "{s}");
        // build_id before recipe before input before output (header first).
        let p_br = s.find("[buildroot]").unwrap();
        let p_re = s.find("[recipe]").unwrap();
        let p_in = s.find("[[input]]").unwrap();
        let p_out = s.find("[[output]]").unwrap();
        assert!(p_br < p_re && p_re < p_in && p_in < p_out, "{s}");
    }

    #[test]
    fn license_ref_sorts_by_spdx_and_is_optional() {
        let mut r = record(vec![], vec![output("lib")]);
        r.license_ref = vec![
            LicenseRef { spdx: "curl".into(), sha256: "c".repeat(64) },
            LicenseRef { spdx: "Apache-2.0".into(), sha256: "a".repeat(64) },
        ];
        let body = String::from_utf8(r.canonical_bytes()).unwrap();
        let a = body.find("Apache-2.0").expect("Apache-2.0 present");
        let c = body.find("\"curl\"").expect("curl present");
        assert!(a < c, "license_ref sorted by spdx:\n{body}");
        let parsed = parse_record(&body).unwrap();
        assert_eq!(parsed.license_ref.len(), 2);
        assert_eq!(parsed.license_ref[0].spdx, "Apache-2.0");

        // A record with no license_ref emits no section and parses back empty
        // (schema-1 back-compat).
        let bare = record(vec![], vec![output("lib")]);
        let bare_body = String::from_utf8(bare.canonical_bytes()).unwrap();
        assert!(!bare_body.contains("license_ref"), "{bare_body}");
        assert!(parse_record(&bare_body).unwrap().license_ref.is_empty());
    }

    #[test]
    fn sources_sort_and_are_optional_and_signed() {
        let mut r = record(vec![], vec![output("lib")]);
        r.sources = vec![
            SourceEntry { name: "patch".into(), sha256: "b".repeat(64), spdx: "GPL-3.0-only".into(), verified_by: String::new(), key_fpr: String::new(), sig_created: None },
            SourceEntry { name: "main".into(), sha256: "a".repeat(64), spdx: "GPL-3.0-only".into(), verified_by: String::new(), key_fpr: String::new(), sig_created: None },
        ];
        let body = String::from_utf8(r.canonical_bytes()).unwrap();
        assert!(body.contains("[[source]]"), "{body}");
        let m = body.find("\"main\"").expect("main present");
        let p = body.find("\"patch\"").expect("patch present");
        assert!(m < p, "sources sorted by name:\n{body}");

        // The section is inside the signed body: attaching a signature does
        // not alter it, and it round-trips through parse.
        let before = r.canonical_bytes();
        r.signature = Some(sig());
        assert_eq!(r.canonical_bytes(), before);
        let parsed = parse_record(std::str::from_utf8(&r.signed_bytes()).unwrap()).unwrap();
        assert_eq!(parsed.sources.len(), 2);
        assert_eq!(parsed.sources[0].name, "main");
    }

    #[test]
    fn source_attestation_serializes_round_trips_and_is_signed() {
        let mut r = record(vec![], vec![output("lib")]);
        r.sources = vec![SourceEntry {
            name: "main".into(),
            sha256: "a".repeat(64),
            spdx: "GPL-3.0-only".into(),
            verified_by: "gpg".into(),
            key_fpr: "ABCD1234".into(),
            sig_created: Some("2026-01-04T00:00:00+00:00".into()),
        }];
        let body = String::from_utf8(r.canonical_bytes()).unwrap();
        assert!(body.contains("verified_by = \"gpg\""), "{body}");
        assert!(body.contains("key_fpr = \"ABCD1234\""), "{body}");
        assert!(body.contains("sig_created ="), "{body}");

        // Inside the signed body (unchanged by attaching a signature) and
        // round-trips through parse.
        let before = r.canonical_bytes();
        r.signature = Some(sig());
        assert_eq!(r.canonical_bytes(), before);
        let parsed = parse_record(std::str::from_utf8(&r.signed_bytes()).unwrap()).unwrap();
        let s = &parsed.sources[0];
        assert_eq!(s.verified_by, "gpg");
        assert_eq!(s.key_fpr, "ABCD1234");
        assert_eq!(s.sig_created.as_deref(), Some("2026-01-04T00:00:00+00:00"));
    }

    #[test]
    fn source_without_attestation_omits_the_fields_byte_for_byte() {
        // A source with no attestation must serialize identically to the
        // pre-schema-4 shape: no verified_by/key_fpr/sig_created keys. The
        // record is signed, so an unattested source in a re-verified old
        // record must reproduce the same bytes.
        let mut r = record(vec![], vec![output("lib")]);
        r.sources = vec![SourceEntry {
            name: "main".into(),
            sha256: "a".repeat(64),
            spdx: "GPL-3.0-only".into(),
            verified_by: String::new(),
            key_fpr: String::new(),
            sig_created: None,
        }];
        let body = String::from_utf8(r.canonical_bytes()).unwrap();
        assert!(!body.contains("verified_by"), "{body}");
        assert!(!body.contains("key_fpr"), "{body}");
        assert!(!body.contains("sig_created"), "{body}");
    }

    #[test]
    fn schema_2_record_without_sources_still_parses() {
        // A record blob predating schema 3 carries no [[source]] section;
        // serde(default) fills an empty vec so the verifier still reads it.
        let legacy = "\
[buildroot]\n\
kind = \"buildroot-attestation\"\n\
schema = 2\n\
build_id = \"01OLD\"\n\
registry = \"base\"\n\
registry_sha = \"\"\n\
buildroot_repo = \"Buildroot-1.5\"\n\
source_date_epoch = 0\n\
env_fingerprint = \"sha256:0\"\n\
winning_probe = \"make\"\n\n\
[recipe]\n\
name = \"zstd\"\n\
version = \"1.5.7\"\n\
release = 13\n\
source_sha256 = \"deadbeef\"\n";
        let parsed = parse_record(legacy).expect("schema-2 record parses");
        assert!(parsed.sources.is_empty());
        assert_eq!(parsed.buildroot.schema, 2);
    }

    // A record with no source emits no [[source]] section (skip_serializing_if).
    #[test]
    fn no_sources_emits_no_section() {
        let bare = record(vec![], vec![output("lib")]);
        let body = String::from_utf8(bare.canonical_bytes()).unwrap();
        assert!(!body.contains("[[source]]"), "{body}");
        assert!(parse_record(&body).unwrap().sources.is_empty());
    }

    /// A record carrying no recipe bundle (schema 1-4 shape) produces
    /// byte-identical canonical bytes to before the field existed: the field
    /// skip-serializes when None. If this breaks, every prior record signature
    /// breaks.
    #[test]
    fn absent_bundle_sha_does_not_appear_in_canonical_bytes() {
        let r = record(Vec::new(), Vec::new());
        assert!(r.recipe.recipe_bundle_sha256.is_none());
        let text = String::from_utf8(r.canonical_bytes()).unwrap();
        assert!(
            !text.contains("recipe_bundle_sha256"),
            "an absent bundle sha must not serialize: {text}"
        );
    }

    #[test]
    fn present_bundle_sha_round_trips() {
        let mut r = record(Vec::new(), Vec::new());
        r.recipe.recipe_bundle_sha256 = Some("ab".repeat(32));
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        assert!(text.contains(&format!("recipe_bundle_sha256 = \"{}\"", "ab".repeat(32))));
        let parsed = parse_record(&text).expect("parses");
        assert_eq!(parsed.recipe.recipe_bundle_sha256, Some("ab".repeat(32)));
    }

    #[test]
    fn old_blob_parses_forward_with_none() {
        let r = record(Vec::new(), Vec::new());
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        let parsed = parse_record(&text).expect("parses");
        assert_eq!(parsed.recipe.recipe_bundle_sha256, None);
    }

    /// The schema-6 invariant that matters: a record whose builder identity is
    /// unset must serialize exactly as a schema 1-5 record did. The record is
    /// signed over these bytes, so a non-preserving addition would invalidate
    /// every attestation already published.
    #[test]
    fn empty_builder_identity_byte_preserves_older_records() {
        let mut r = record(Vec::new(), Vec::new());
        r.buildroot.builder = String::new();
        r.buildroot.builder_version = String::new();
        r.buildroot.probe_policy_sha256 = String::new();
        let text = String::from_utf8(r.canonical_bytes()).unwrap();
        for field in ["builder", "builder_version", "probe_policy_sha256"] {
            assert!(
                !text.contains(field),
                "unset {field} must not serialize: {text}"
            );
        }
    }

    #[test]
    fn builder_identity_round_trips() {
        let r = record(Vec::new(), Vec::new());
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        assert!(text.contains("builder = \"ur\""));
        assert!(text.contains("builder_version = \"v0.3.1-42-gda5cbbe3\""));
        let parsed = parse_record(&text).expect("parses");
        assert_eq!(parsed.buildroot.builder, "ur");
        assert_eq!(parsed.buildroot.builder_version, "v0.3.1-42-gda5cbbe3");
        assert_eq!(parsed.buildroot.probe_policy_sha256, "a".repeat(64));
    }

    /// A pre-schema-6 blob has none of the three fields; it must parse forward
    /// with them empty rather than failing.
    #[test]
    fn schema_5_blob_parses_forward_without_builder_identity() {
        let mut r = record(Vec::new(), Vec::new());
        r.buildroot.schema = 5;
        r.buildroot.builder = String::new();
        r.buildroot.builder_version = String::new();
        r.buildroot.probe_policy_sha256 = String::new();
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        let parsed = parse_record(&text).expect("parses");
        assert_eq!(parsed.buildroot.schema, 5);
        assert!(parsed.buildroot.builder.is_empty());
        assert!(parsed.buildroot.builder_version.is_empty());
        assert!(parsed.buildroot.probe_policy_sha256.is_empty());
    }

    /// An empty `probe_policy_sha256` is meaningful: it says the build ran on
    /// the compiled-in default, which is in version control. It must not be
    /// confused with "a policy was used and we forgot to record it".
    #[test]
    fn builtin_policy_records_no_policy_sha() {
        let mut r = record(Vec::new(), Vec::new());
        r.buildroot.probe_policy_sha256 = String::new();
        let text = String::from_utf8(r.signed_bytes()).unwrap();
        assert!(!text.contains("probe_policy_sha256"));
        assert!(text.contains("builder = \"ur\""), "builder identity survives");
    }
}
