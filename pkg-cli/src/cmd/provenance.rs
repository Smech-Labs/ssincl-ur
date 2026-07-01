//! `pkg provenance verify` -- the record-and-completeness half of the
//! offline-repro verifier (docs/design/buildroot-attestation.md "The
//! consumer"). Given a published pkg-meta it reads the signed provenance
//! record its stub points at, verifies the signature over the canonical
//! body, confirms the pkg-meta is bound in the record's signed `[[output]]`
//! (never trust the stub pointer alone), and checks that every pinned
//! `[[input]]` is present and hash-intact -- payload blob and source
//! pkg-meta both. That is "can this be reproduced offline, and is its
//! provenance sound?"; the actual rebuild + payload diff is the next slice.
//!
//! Inputs span repos (the floor is `Buildroot-1.5`, the overlay `Base`), so
//! each input resolves against the sibling repo named on the `InputRef`,
//! under the parent of the global `--repo` root.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::cli::ProvVerifyArgs;
use crate::cmd::{Ctx, Error};
use crate::common::repo;

pub fn verify(ctx: &Ctx, args: ProvVerifyArgs) -> Result<(), Error> {
    let root = &ctx.repo_dir;
    let meta_path = &args.meta;

    // The target we are verifying provenance for.
    let manifest = repo::read_manifest(meta_path)?;
    let p = &manifest.package;

    // 1. Stub beside the pkg-meta -> record sha.
    let stub_path = meta_path.with_file_name("provenance.toml");
    let stub_text = read_to_string(&stub_path)?;
    let stub = pkg_format::provenance::parse_stub(&stub_text)
        .map_err(|e| prov(format!("parse stub {}: {e}", stub_path.display())))?;
    let record_sha = stub.provenance.record_sha().ok_or_else(|| {
        prov(format!(
            "stub {} record pointer is not `sha256:<hex>`",
            stub_path.display()
        ))
    })?;

    // 2. Record blob + integrity: the blob must hash to the sha the stub names.
    let blob_path = repo_layout::provenance_path(root, record_sha)
        .map_err(|e| prov(format!("record path for {record_sha}: {e}")))?;
    let blob = read(&blob_path)?;
    let blob_sha = sha256_hex(&blob);
    if blob_sha != record_sha {
        return Err(prov(format!(
            "record blob sha256 mismatch: stub names {record_sha}, blob hashes to {blob_sha}"
        )));
    }
    let record = pkg_format::provenance::parse_record(&String::from_utf8_lossy(&blob))
        .map_err(|e| prov(format!("parse record {}: {e}", blob_path.display())))?;

    // 3. Signature over the canonical (signature-free) body.
    let sig = record
        .signature
        .as_ref()
        .ok_or_else(|| prov("record is unsigned".into()))?;
    let pubkey = pkg_sign::decode_pubkey(&sig.public_key)
        .map_err(|e| prov(format!("decode record public_key: {e}")))?;
    let signature = pkg_sign::Signature::from_hex(&sig.value)
        .map_err(|e| prov(format!("decode record signature: {e}")))?;
    pkg_sign::verify_bytes(&pubkey, &record.canonical_bytes(), &signature)
        .map_err(|e| prov(format!("record signature INVALID: {e}")))?;

    // 4. Output binding: the target pkg-meta must appear in the SIGNED
    // [[output]], by coordinate AND payload hash. Trusting the stub pointer
    // alone admits a manifest -> wrong-provenance confusion attack.
    let bound = record.output.iter().any(|o| {
        o.name == p.name
            && o.subpkg == p.subpkg
            && o.version == p.version
            && o.release == p.release
            && o.arch == p.arch
            && o.payload_sha256 == manifest.payload.sha256
    });
    if !bound {
        return Err(prov(format!(
            "{}/{} {}-{}.{} (payload {}) is not bound in the record's [[output]] -- stub/record mismatch",
            p.name, p.subpkg, p.version, p.release, p.arch, abbrev(&manifest.payload.sha256)
        )));
    }

    // 5. Every pinned input present + hash-intact, resolved against its repo.
    let total = record.input.len();
    let mut problems: Vec<String> = Vec::new();
    for input in &record.input {
        let input_root = repo_root_for(root, &input.repo);

        // Payload blob (content-addressed under the input's repo).
        match repo_layout::data_path(&input_root, &input.payload_sha256) {
            Ok(dp) => match std::fs::read(&dp) {
                Ok(bytes) => {
                    let got = sha256_hex(&bytes);
                    if got != input.payload_sha256 {
                        problems.push(format!(
                            "{}:{}/{} payload corrupt: want {} got {}",
                            input.repo,
                            input.name,
                            input.subpkg,
                            abbrev(&input.payload_sha256),
                            abbrev(&got)
                        ));
                    }
                }
                Err(_) => problems.push(format!(
                    "{}:{}/{} payload MISSING ({})",
                    input.repo,
                    input.name,
                    input.subpkg,
                    dp.display()
                )),
            },
            Err(e) => problems.push(format!(
                "{}:{}/{} payload sha invalid in record: {e}",
                input.repo, input.name, input.subpkg
            )),
        }

        // Source pkg-meta (name-addressed).
        let mp = repo_layout::pkgs_path(
            &input_root,
            &input.name,
            &input.subpkg,
            &input.version,
            input.release as u64,
            &input.arch,
        );
        match std::fs::read(&mp) {
            Ok(bytes) => {
                let got = sha256_hex(&bytes);
                if got != input.manifest_sha256 {
                    problems.push(format!(
                        "{}:{}/{} pkg-meta corrupt: want {} got {}",
                        input.repo,
                        input.name,
                        input.subpkg,
                        abbrev(&input.manifest_sha256),
                        abbrev(&got)
                    ));
                }
            }
            Err(_) => problems.push(format!(
                "{}:{}/{} pkg-meta MISSING ({})",
                input.repo,
                input.name,
                input.subpkg,
                mp.display()
            )),
        }
    }

    if !problems.is_empty() {
        let shown = problems.len().min(20);
        let mut msg = format!(
            "reproduction-INCOMPLETE: {} problem(s) across {} input(s):",
            problems.len(),
            total
        );
        for p in problems.iter().take(shown) {
            msg.push_str(&format!("\n  - {p}"));
        }
        if problems.len() > shown {
            msg.push_str(&format!("\n  ... {} more", problems.len() - shown));
        }
        return Err(prov(msg));
    }

    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "meta": meta_path.display().to_string(),
            "record": record_sha,
            "signed_by": sig.public_key,
            "output_bound": true,
            "inputs_total": total,
            "inputs_verified": total,
            "buildroot_repo": record.buildroot.buildroot_repo,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!(
            "verified {}/{} {}-{}.{}",
            p.name, p.subpkg, p.version, p.release, p.arch
        );
        println!("  record         {record_sha}");
        println!("  signed_by      {}", sig.public_key);
        println!("  buildroot      {}", record.buildroot.buildroot_repo);
        println!("  output bound   yes");
        println!("  inputs         {total} present + hash-intact");
    }
    Ok(())
}

/// Resolve the on-disk root for an input's repo. Repos are siblings under a
/// common parent (`/data/repo/<name>`); an input tagged with the target's
/// own repo resolves to `root` itself.
fn repo_root_for(root: &Path, repo_name: &str) -> PathBuf {
    if root.file_name().and_then(|n| n.to_str()) == Some(repo_name) {
        return root.to_path_buf();
    }
    match root.parent() {
        Some(parent) => parent.join(repo_name),
        None => root.join(repo_name),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn abbrev(h: &str) -> String {
    h.chars().take(16).collect()
}

fn prov(msg: String) -> Error {
    Error::Provenance(msg)
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_to_string(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::provenance::{
        Header, InputRef, KIND, OutputRef, Record, RecipeSection, SCHEMA, Signature, stub_bytes,
    };
    use pkg_format::{
        Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
        Signature as MSig,
    };

    fn mani(name: &str, subpkg: &str, ver: &str, rel: u32, arch: &str, payload: &str) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: ver.into(),
                release: rel,
                arch: arch.into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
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
            files: vec![],
            signature: MSig {
                algorithm: "ed25519".into(),
                public_key: "ab".repeat(32),
                value: "cd".repeat(64),
            },
        }
    }

    /// Write a pkg-meta into the repo layout; return its on-disk sha256.
    fn write_pkgmeta(
        root: &Path,
        name: &str,
        subpkg: &str,
        ver: &str,
        rel: u32,
        arch: &str,
        payload: &str,
    ) -> (PathBuf, String) {
        let bytes = pkg_format::canonical_bytes(&mani(name, subpkg, ver, rel, arch, payload));
        let path = repo_layout::pkgs_path(root, name, subpkg, ver, rel as u64, arch);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        (path, sha256_hex(&bytes))
    }

    fn ctx_for(root: &Path) -> Ctx {
        Ctx {
            state_root: root.to_path_buf(),
            repo_dir: root.to_path_buf(),
            payload_dir: root.to_path_buf(),
            repo_url: None,
            tuf_root: None,
            json: false,
        }
    }

    #[test]
    fn verifies_signed_record_then_flags_a_tampered_input() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Base");
        std::fs::create_dir_all(&root).unwrap();

        // One input: pkg-meta (repo "Base" -> resolves to root itself) + payload blob.
        let (_im, in_meta_sha) = write_pkgmeta(&root, "zlib", "lib", "1.3.2", 10, "x86_64", "aa");
        let in_payload = b"input-payload-bytes";
        let in_payload_sha = sha256_hex(in_payload);
        let dp = repo_layout::data_path(&root, &in_payload_sha).unwrap();
        std::fs::create_dir_all(dp.parent().unwrap()).unwrap();
        std::fs::write(&dp, in_payload).unwrap();

        // The output pkg-meta the record binds.
        let out_payload = "cc".repeat(32);
        let (out_meta, _) = write_pkgmeta(&root, "acl", "lib", "2.3.2", 7, "x86_64", &out_payload);

        let mut record = Record {
            buildroot: Header {
                kind: KIND.into(),
                schema: SCHEMA,
                build_id: "job-x".into(),
                registry: "base".into(),
                registry_sha: "0".into(),
                buildroot_repo: "Buildroot-1.5".into(),
                source_date_epoch: 0,
                env_fingerprint: "sha256:0".into(),
                winning_probe: "make".into(),
            },
            recipe: RecipeSection {
                name: "acl".into(),
                version: "2.3.2".into(),
                release: 7,
                source_sha256: "0".repeat(64),
            },
            input: vec![InputRef {
                repo: "Base".into(),
                name: "zlib".into(),
                subpkg: "lib".into(),
                version: "1.3.2".into(),
                release: 10,
                arch: "x86_64".into(),
                payload_sha256: in_payload_sha.clone(),
                manifest_sha256: in_meta_sha,
                file_count: 1,
                origin: "floor".into(),
            }],
            output: vec![OutputRef {
                name: "acl".into(),
                subpkg: "lib".into(),
                version: "2.3.2".into(),
                release: 7,
                arch: "x86_64".into(),
                payload_sha256: out_payload,
            }],
            signature: None,
        };
        let (pk, sk) = pkg_sign::generate();
        let sig = pkg_sign::sign_bytes(&sk, &record.canonical_bytes());
        record.signature = Some(Signature {
            algorithm: "ed25519".into(),
            public_key: pkg_sign::encode_pubkey(&pk),
            value: sig.to_hex(),
        });
        let blob = record.signed_bytes();
        let record_sha = sha256_hex(&blob);
        let bp = repo_layout::provenance_path(&root, &record_sha).unwrap();
        std::fs::create_dir_all(bp.parent().unwrap()).unwrap();
        std::fs::write(&bp, &blob).unwrap();
        std::fs::write(
            out_meta.with_file_name("provenance.toml"),
            stub_bytes("job-x", &format!("sha256:{record_sha}")),
        )
        .unwrap();

        let ctx = ctx_for(&root);
        verify(&ctx, ProvVerifyArgs { meta: out_meta.clone() })
            .unwrap_or_else(|e| panic!("clean record should verify: {e}"));

        // Tamper the input payload -> reproduction-incomplete.
        std::fs::write(&dp, b"tampered").unwrap();
        let err = verify(&ctx, ProvVerifyArgs { meta: out_meta }).unwrap_err();
        assert!(
            matches!(&err, Error::Provenance(m) if m.contains("INCOMPLETE") && m.contains("corrupt")),
            "{err:?}"
        );
    }

    #[test]
    fn repo_root_for_resolves_self_and_siblings() {
        let base = Path::new("/data/repo/Base");
        assert_eq!(repo_root_for(base, "Base"), PathBuf::from("/data/repo/Base"));
        assert_eq!(
            repo_root_for(base, "Buildroot-1.5"),
            PathBuf::from("/data/repo/Buildroot-1.5")
        );
    }
}
