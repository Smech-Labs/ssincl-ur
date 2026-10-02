//! Bootstrap fixed-point attestation emission.
//!
//! On a completed round the round driver writes a signed attestation
//! under `<witness-repo>/attestations/<round-id>.toml`. The schema
//! matches what dispatch-web already reads (`dispatch-web/src/stages.rs`,
//! the `[attestation]` table) plus the `[verifier]` and `[[targets]]`
//! tables specified in `bootstrap-rebuild.md`. The `[signature]` table
//! holds an Ed25519 signature, produced by the [`Attestation`]-role key,
//! over the canonical body bytes -- everything written before the
//! `[signature]` table.
//!
//! The body is rendered deterministically (fixed field order, targets
//! sorted by coordinate, `files_root` over a sorted file map), so given
//! the same inputs the attestation is byte-stable. `round_id` and
//! `finished_at` are injected by the caller rather than minted here,
//! which keeps emission a pure function of its inputs and testable.
//!
//! [`Attestation`]: crate::signing::SigningKeyRole::Attestation

use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::Error;
use fixed_point::{Coord, FixedPoint, files_root};
use crate::signing::{Signature, SigningKeyRole, SigningService};

/// Everything an attestation records about a round. Borrowed -- the
/// caller owns the manifests and the comparison result.
pub struct AttestationInput<'a> {
    pub round_id: &'a str,
    pub finished_at: &'a str,
    pub registry: &'a str,
    pub registry_sha: &'a str,
    pub stage1_repo: &'a str,
    pub stage2_repo: &'a str,
    /// TUF `root.json` content hash for each stage, or `""` when the
    /// stage repo carries no TUF metadata (dev-mode repos may not).
    pub stage1_root: &'a str,
    pub stage2_root: &'a str,
    /// The witness stage's (stage2) manifests -- the source of the
    /// per-target rows.
    pub witness_manifests: &'a [Manifest],
    pub fixed_point: &'a FixedPoint,
    /// Public key of the Attestation-role signer, recorded so the
    /// attestation is self-verifying.
    pub attestation_pubkey: [u8; 32],
}

/// Render, sign, and atomically write the attestation. Returns the
/// written path (`<witness-repo>/attestations/<round-id>.toml`).
pub fn emit(
    input: &AttestationInput<'_>,
    signer: &dyn SigningService,
    witness_repo_root: &Path,
) -> Result<PathBuf, Error> {
    let body = render_body(input);
    let sig = signer.sign_manifest(SigningKeyRole::Attestation, body.as_bytes())?;

    let mut doc = body;
    doc.push_str(&render_signature(&sig, &input.attestation_pubkey));

    let path = witness_repo_root
        .join("attestations")
        .join(format!("{}.toml", input.round_id));
    repo_layout::atomic_write(&path, doc.as_bytes()).map_err(|e| Error::Attestation {
        message: format!("write {}: {e}", path.display()),
    })?;
    Ok(path)
}

fn render_body(input: &AttestationInput<'_>) -> String {
    let fp = input.fixed_point;
    let mut s = String::new();

    s.push_str("[attestation]\n");
    kv(&mut s, "kind", "bootstrap-fixed-point");
    kv(&mut s, "round_id", input.round_id);
    kv(&mut s, "finished_at", input.finished_at);
    kv(&mut s, "registry", input.registry);
    kv(&mut s, "registry_sha", input.registry_sha);
    iv(&mut s, "recipes_total", fp.total as u64);
    iv(&mut s, "recipes_pass", fp.matched as u64);
    iv(&mut s, "recipes_fail", fp.fail_count() as u64);

    s.push_str("\n[verifier]\n");
    kv(&mut s, "stage1_repo", input.stage1_repo);
    kv(&mut s, "stage2_repo", input.stage2_repo);
    kv(&mut s, "stage1_root", input.stage1_root);
    kv(&mut s, "stage2_root", input.stage2_root);

    let mut targets: Vec<&Manifest> = input.witness_manifests.iter().collect();
    targets.sort_by_key(|m| Coord::of(m));
    targets.dedup_by_key(|m| Coord::of(m));
    for m in targets {
        s.push_str("\n[[targets]]\n");
        kv(&mut s, "name", &m.package.name);
        kv(&mut s, "subpkg", &m.package.subpkg);
        kv(&mut s, "version", &m.package.version);
        iv(&mut s, "release", m.package.release as u64);
        kv(&mut s, "arch", &m.package.arch);
        kv(&mut s, "payload_sha", &m.payload.sha256);
        kv(&mut s, "files_root", &files_root(m));
    }
    s
}

fn render_signature(sig: &Signature, pubkey: &[u8; 32]) -> String {
    let mut s = String::from("\n[signature]\n");
    kv(&mut s, "algorithm", &sig.algorithm);
    kv(&mut s, "key_id", &sig.key_id);
    kv(&mut s, "public_key", &hex::encode(pubkey));
    kv(&mut s, "value", &hex::encode(&sig.bytes));
    s
}

fn kv(s: &mut String, key: &str, value: &str) {
    s.push_str(key);
    s.push_str(" = \"");
    s.push_str(&esc(value));
    s.push_str("\"\n");
}

fn iv(s: &mut String, key: &str, value: u64) {
    s.push_str(key);
    s.push_str(" = ");
    s.push_str(&value.to_string());
    s.push('\n');
}

/// Escape a TOML basic-string value. Package coordinates and hex digests
/// never carry these, but registry metadata is operator-supplied, so the
/// escaper keeps a stray quote or backslash from producing invalid TOML.
fn esc(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < '\u{20}' || c == '\u{7f}' => out.push_str(&format!("\\u{:04X}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fixed_point::compare;
    use crate::signing_hot::HotSigningService;
    use ed25519_dalek::{Verifier, VerifyingKey};
    use pkg_format::{
        Deps, Drops, FileEntry, License, Meta, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature as PkgSig,
    };

    fn manifest(name: &str, subpkg: &str, payload: &str) -> Manifest {
        Manifest {
            meta: Meta::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "sha256".into(),
                sha256: payload.into(),
                size: 1,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/bin/{name}"),
                mode: 0o755,
                sha256: "ff".into(),
                size: 1,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: PkgSig {
                algorithm: "ed25519".into(),
                public_key: "ab".into(),
                value: "cd".into(),
            },
        }
    }

    // Minimal mirror of dispatch-web's reader, proving wire compat.
    #[derive(serde::Deserialize)]
    struct Doc {
        attestation: Att,
        verifier: Ver,
        #[serde(default)]
        targets: Vec<Tgt>,
        signature: Sig,
    }
    #[derive(serde::Deserialize)]
    struct Att {
        kind: String,
        round_id: String,
        finished_at: String,
        registry: String,
        registry_sha: String,
        recipes_total: u32,
        recipes_pass: u32,
        recipes_fail: u32,
    }
    #[derive(serde::Deserialize)]
    struct Ver {
        stage1_repo: String,
        stage2_repo: String,
    }
    #[derive(serde::Deserialize)]
    struct Tgt {
        name: String,
        payload_sha: String,
        files_root: String,
    }
    #[derive(serde::Deserialize)]
    struct Sig {
        public_key: String,
        value: String,
    }

    fn input<'a>(
        manifests: &'a [Manifest],
        fp: &'a FixedPoint,
        pubkey: [u8; 32],
    ) -> AttestationInput<'a> {
        AttestationInput {
            round_id: "01JROUNDID000000000000000",
            finished_at: "2026-06-21T00:00:00Z",
            registry: "bootstrap",
            registry_sha: "deadbeef",
            stage1_repo: "bootstrap-stage1",
            stage2_repo: "bootstrap-stage2",
            stage1_root: "",
            stage2_root: "",
            witness_manifests: manifests,
            fixed_point: fp,
            attestation_pubkey: pubkey,
        }
    }

    #[test]
    fn emits_parseable_attestation_matching_the_web_schema() {
        let dir = std::env::temp_dir().join(format!("att-{}", ulid::Ulid::new()));
        let witness = vec![manifest("gcc", "lib", "p1"), manifest("bash", "bin", "p2")];
        let fp = compare(&witness, &witness);
        let signer = HotSigningService::new().with_attestation_seed([7u8; 32]);
        let pk = signer.public_key(SigningKeyRole::Attestation).unwrap();

        let path = emit(&input(&witness, &fp, pk), &signer, &dir).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let doc: Doc = toml::from_str(&text).unwrap();

        assert_eq!(doc.attestation.kind, "bootstrap-fixed-point");
        assert_eq!(doc.attestation.round_id, "01JROUNDID000000000000000");
        assert_eq!(doc.attestation.registry, "bootstrap");
        assert_eq!(doc.attestation.registry_sha, "deadbeef");
        assert_eq!(doc.attestation.recipes_total, 2);
        assert_eq!(doc.attestation.recipes_pass, 2);
        assert_eq!(doc.attestation.recipes_fail, 0);
        assert_eq!(doc.attestation.finished_at, "2026-06-21T00:00:00Z");
        assert_eq!(doc.verifier.stage1_repo, "bootstrap-stage1");
        assert_eq!(doc.verifier.stage2_repo, "bootstrap-stage2");
        // Targets sorted by coordinate: bash before gcc.
        assert_eq!(doc.targets.len(), 2);
        assert_eq!(doc.targets[0].name, "bash");
        assert_eq!(doc.targets[1].name, "gcc");
        assert_eq!(doc.targets[1].payload_sha, "p1");
        assert_eq!(doc.targets[0].files_root, files_root(&witness[1]));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn signature_verifies_over_the_body_with_the_recorded_key() {
        let dir = std::env::temp_dir().join(format!("att-{}", ulid::Ulid::new()));
        let witness = vec![manifest("gcc", "lib", "p1")];
        let fp = compare(&witness, &witness);
        let signer = HotSigningService::new().with_attestation_seed([3u8; 32]);
        let pk = signer.public_key(SigningKeyRole::Attestation).unwrap();

        let path = emit(&input(&witness, &fp, pk), &signer, &dir).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();

        // The signed bytes are the body -- everything before the
        // appended "\n[signature]\n".
        let (body, _sig_table) = text.split_once("\n[signature]\n").unwrap();
        let doc: Doc = toml::from_str(&text).unwrap();
        let pk_bytes: [u8; 32] = hex::decode(&doc.signature.public_key)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(pk_bytes, pk);

        let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig_bytes: Vec<u8> = hex::decode(&doc.signature.value).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
        vk.verify(body.as_bytes(), &sig)
            .expect("signature must verify over the body bytes");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn body_render_is_byte_stable_for_fixed_inputs() {
        let witness = vec![manifest("gcc", "lib", "p1"), manifest("bash", "bin", "p2")];
        let fp = compare(&witness, &witness);
        let a = render_body(&input(&witness, &fp, [0u8; 32]));
        let b = render_body(&input(&witness, &fp, [0u8; 32]));
        assert_eq!(a, b);
    }

    #[test]
    fn an_identical_witness_duplicate_is_listed_once() {
        let witness = vec![manifest("gcc", "lib", "p1"), manifest("gcc", "lib", "p1")];
        let fp = compare(&witness, &witness);
        assert_eq!(fp.total, 1);
        let body = render_body(&input(&witness, &fp, [0u8; 32]));
        let doc: toml::Table = toml::from_str(&body).unwrap();
        assert_eq!(doc["targets"].as_array().unwrap().len(), 1);
        assert_eq!(doc["attestation"]["recipes_total"].as_integer(), Some(1));
    }

    #[test]
    fn missing_attestation_key_is_an_error() {
        let dir = std::env::temp_dir().join(format!("att-{}", ulid::Ulid::new()));
        let witness = vec![manifest("gcc", "lib", "p1")];
        let fp = compare(&witness, &witness);
        let signer = HotSigningService::new(); // no attestation key
        let err = emit(&input(&witness, &fp, [0u8; 32]), &signer, &dir).unwrap_err();
        assert!(matches!(err, Error::Signing { .. }));
    }

    #[test]
    fn esc_escapes_every_control_char_into_parseable_toml() {
        let raw = "reg\u{1}x\u{7f}y\u{1b}";
        let doc = format!("v = \"{}\"\n", esc(raw));
        let parsed: toml::Table = toml::from_str(&doc).unwrap();
        assert_eq!(parsed["v"].as_str(), Some(raw));
    }

    #[test]
    fn esc_escapes_quote_and_backslash() {
        assert_eq!(esc(r#"a"b\c"#), r#"a\"b\\c"#);
    }
}
