//! Per-build buildroot attestation record.
//!
//! A signed, content-addressed record of exactly which input artifacts
//! (pinned by payload + manifest sha256) formed one `pkg-build`
//! invocation's sysroot, plus the assembly facts (winning probe,
//! source-date epoch, canonical-env fingerprint, registry sha) a third
//! party needs to replay the build and verify it byte-for-byte.
//!
//! This module owns the record TYPES and their canonical serialization.
//! The worker (`worker_pipeline`) assembles a [`Record`] from the
//! hashed sysroot input set + the build's outputs; content-addressed
//! storage, the `pkg-meta` stub, and the stage-key signature land in
//! later slices (see `docs/design/buildroot-attestation.md`).

use serde::{Deserialize, Serialize};

pub const KIND: &str = "buildroot-attestation";
pub const SCHEMA: u32 = 1;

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
    pub env_fingerprint: String,
    pub winning_probe: String,
}

/// The `[recipe]` section: what was built, pinned to its registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeSection {
    pub name: String,
    pub version: String,
    pub release: u32,
    pub source_sha256: String,
}

/// A full buildroot attestation, minus the `[signature]` block (added at
/// sign time in a later slice). [`canonical_bytes`](Record::canonical_bytes)
/// is exactly the byte form the signature will cover and the content
/// address will hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub buildroot: Header,
    pub recipe: RecipeSection,
    #[serde(default, rename = "input")]
    pub input: Vec<InputRef>,
    #[serde(default, rename = "output")]
    pub output: Vec<OutputRef>,
}

fn input_key(i: &InputRef) -> (&str, &str, &str, &str, u32, &str) {
    (&i.repo, &i.name, &i.subpkg, &i.version, i.release, &i.arch)
}

fn output_key(o: &OutputRef) -> (&str, &str, &str, u32, &str) {
    (&o.name, &o.subpkg, &o.version, o.release, &o.arch)
}

impl Record {
    /// Deterministic TOML: `input`/`output` sorted by their coordinate,
    /// struct field order fixed by declaration. Same logical record ->
    /// same bytes, regardless of the order passes assembled the inputs.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.input.sort_by(|a, b| input_key(a).cmp(&input_key(b)));
        c.output.sort_by(|a, b| output_key(a).cmp(&output_key(b)));
        // The record is all tables/arrays at the top level (no root
        // scalars), so the serializer cannot hit toml's "scalar after
        // table" ordering hazard; this never errors.
        toml::to_string(&c)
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
                env_fingerprint: "sha256:envfp".into(),
                winning_probe: "make".into(),
            },
            recipe: RecipeSection {
                name: "zstd".into(),
                version: "1.5.7".into(),
                release: 13,
                source_sha256: "zstd-src".into(),
            },
            input: inputs,
            output: outputs,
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
}
