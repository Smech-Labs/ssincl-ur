//! `seed_attach_upstream`: attach a fetched upstream source to a target missing one.

use serde_json::{Value, json};

use crate::model::TargetState;

use super::{Context, arg_string, opt_arg_string, wake_designer_if_configured};

/// The in-process route: fetch, write a stub recipe and resolve the UpstreamUrlMissing block.
pub(crate) fn tool_seed_attach_upstream(
    ctx: &Context<'_>,
    args: &Value,
) -> Result<Value, String> {
    let decided_by = arg_string(args, "decided_by")?;
    attach_upstream(ctx, args, &decided_by, UrlSchemes::AnyFetchable)
}

/// `file://` reads the server's own disk, so only the in-process transport may use it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UrlSchemes {
    HttpOnly,
    AnyFetchable,
}

fn check_scheme(field: &str, url: &str, schemes: UrlSchemes) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if schemes == UrlSchemes::HttpOnly
        && !lower.starts_with("http://")
        && !lower.starts_with("https://")
    {
        return Err(format!("{field} must be an http:// or https:// URL; got {url:?}"));
    }
    Ok(())
}

/// The designer-api route: only http and https sources.
pub(crate) fn seed_attach_upstream_as(
    ctx: &Context<'_>,
    args: &Value,
    decided_by: &str,
) -> Result<Value, String> {
    attach_upstream(ctx, args, decided_by, UrlSchemes::HttpOnly)
}

fn attach_upstream(
    ctx: &Context<'_>,
    args: &Value,
    decided_by: &str,
    schemes: UrlSchemes,
) -> Result<Value, String> {
    let target_id_str = arg_string(args, "target_id")?;
    let upstream_url = arg_string(args, "upstream_url")?;
    check_scheme("upstream_url", &upstream_url, schemes)?;
    let license_hint = arg_string(args, "license_hint")?;
    if license_hint.trim().is_empty() {
        return Err(
            "license_hint is required (SPDX expression); \
             the scaffolder refuses to write a recipe with no \
             license_hint and won't accept an 'UNKNOWN' placeholder"
                .to_string(),
        );
    }
    let sha256 = opt_arg_string(args, "sha256");
    let verify_str = opt_arg_string(args, "verify").unwrap_or_else(|| "auto".into());
    let sig_url_arg = opt_arg_string(args, "sig_url");
    if let Some(u) = sig_url_arg.as_deref() {
        check_scheme("sig_url", u, schemes)?;
    }
    let pubkey_arg = opt_arg_string(args, "pubkey");
    let version = opt_arg_string(args, "version");
    let description = opt_arg_string(args, "description").unwrap_or_default();

    let verify = match verify_str.as_str() {
        "auto" => crate::recipe_gen::VerifyMode::Auto,
        "none" => crate::recipe_gen::VerifyMode::None,
        "gpg" => {
            let pubkey = pubkey_arg.as_deref().ok_or_else(|| {
                "verify='gpg' requires the `pubkey` arg with the maintainer's \
                 ASCII-armored public key (-----BEGIN PGP PUBLIC KEY BLOCK-----). \
                 The key gets stored inside the recipe directory as \
                 upstream-key.asc so re-verification stays self-contained."
                    .to_string()
            })?;
            crate::recipe_gen::VerifyMode::Gpg {
                pubkey_armored: pubkey,
                sig_url: sig_url_arg.as_deref(),
            }
        }
        other => {
            return Err(format!(
                "verify must be 'auto', 'gpg', or 'none'; got {other:?}"
            ));
        }
    };

    let target_id = crate::id::TargetId::from(target_id_str.as_str());
    let target = ctx
        .journal
        .get_target(&target_id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("target {target_id_str:?} not found"))?;

    if matches!(
        target.state,
        TargetState::Promoted | TargetState::Abandoned
    ) {
        return Err(format!(
            "target is in terminal state {:?}; refusing to attach",
            target.state.as_str()
        ));
    }
    if let Some(p) = target.recipe_path.as_deref() {
        return Err(format!(
            "target already has a recipe_path ({p}); refusing to overwrite. Withdraw or abandon first if you want to replace it."
        ));
    }

    let dirs = ctx.data_dirs.as_ref().ok_or_else(|| {
        "designer-mcp was not configured with a data dir; cannot attach recipe".to_string()
    })?;

    let outcome = crate::recipe_gen::fetch_and_write_stub(
        dirs,
        &crate::recipe_gen::FetchSpec {
            name: &target.name,
            url: &upstream_url,
            sha256: sha256.as_deref(),
            verify,
            version: version.as_deref(),
            description: &description,
            license_hint: &license_hint,
        },
    )
    .map_err(|e| format!("fetch+write: {e}"))?;

    let recipe_path_str = outcome.candidate_dir.display().to_string();
    // The build path never re-checks the pin-time signature; the journal is the durable record.
    let attestation = outcome.attestation.as_ref().map(|att| crate::rows::SourceAttestationRow {
        sha256: att.sha256.clone(),
        source_name: att.source_name.clone(),
        verified_by: att.verified_by.clone(),
        key_fpr: att.key_fpr.clone(),
        sig_created: att.sig_created.clone(),
        target_id: Some(target_id_str.clone()),
    });
    let resolved_block_id = ctx
        .journal
        .attach_upstream_recipe(
            &target_id,
            &recipe_path_str,
            &upstream_url,
            attestation.as_ref(),
            decided_by,
            "upstream URL attached via seed_attach_upstream",
        )
        .map_err(|e| {
            let _ = std::fs::remove_dir_all(&outcome.candidate_dir);
            format!("attach: {e}")
        })?;

    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target_id": target_id,
        "target_name": target.name,
        "recipe_path": recipe_path_str,
        "upstream_url": upstream_url,
        "sha256": outcome.sha256,
        "size": outcome.size,
        "resolved_block_id": resolved_block_id,
        "designer_woken": woken,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use mcp_stdio::METHOD_NOT_FOUND as JSONRPC_METHOD_NOT_FOUND;
    use serde_json::json;

    use crate::journal::Journal;
    use crate::mcp::test_support::*;
    use crate::model::{BlockKind, TargetState};

    /// Plant a synthetic tarball under a tempdir and return a
    /// `file://` URL pointing at it; lets seed_attach_upstream
    /// drive pkg-fetch without needing network.
    fn synthetic_tarball(tmp: &std::path::Path, name: &str) -> (String, std::path::PathBuf) {
        let path = tmp.join(format!("{name}.tar.gz"));
        // Real bytes don't matter for verify=none; pkg-fetch only
        // sha256s them and reports the size.
        std::fs::write(&path, b"synthetic tarball bytes for testing").unwrap();
        let url = format!("file://{}", path.display());
        (url, path)
    }

    fn seed_target_blocked_on_upstream(
        j: &Journal,
        name: &str,
    ) -> (crate::id::TargetId, crate::id::BlockId) {
        let c = j.insert_closure(&crate::rows::NewClosure {
            name: "stage1".into(),
            spec_path: "/tmp/stage1.toml".into(),
        }).unwrap();
        let t = j.insert_target(&crate::rows::NewTarget {
            closure_id: c,
            name: name.into(),
            upstream: "(auto-seeded; no upstream URL yet)".into(),
            topo_rank: 0,
            recipe_path: None,
        }).unwrap();
        let b = j.open_block(&crate::rows::NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::UpstreamUrlMissing,
            summary: format!("seed {name} has no recipe_path"),
            detail: format!("Resolve via seed_attach_upstream with target_id={}", t.as_str()),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        (t, b)
    }

    #[test]
    fn seed_attach_upstream_happy_path_sets_recipe_resolves_block() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let (target_id, block_id) = seed_target_blocked_on_upstream(&j, "tar");

        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "GPL-3.0-or-later",
            "verify":       "none",
        }));
        let body = payload(&v);

        // The tool reports the fetched bytes' hash + size and the
        // resolved block id.
        assert!(body["sha256"].as_str().unwrap().len() == 64);
        assert!(body["size"].as_u64().unwrap() > 0);
        assert_eq!(body["resolved_block_id"], serde_json::to_value(&block_id).unwrap());

        // Target row is now recipe-attached + back to Building.
        let target = j.get_target(&target_id).unwrap().unwrap();
        let recipe_path = target.recipe_path.as_deref().expect("recipe_path set");
        assert!(std::path::Path::new(recipe_path).exists());
        assert_eq!(target.upstream, tarball_url);
        // The block resolved -> target returns to Pending; the
        // runner's --watch loop picks it up next iteration and
        // advances to Building on its own.
        assert_eq!(target.state, TargetState::Pending);

        // Block was resolved.
        let block = j.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.state, crate::model::BlockState::Resolved);
        assert_eq!(block.resolved_by.as_deref(), Some("auke"));
    }

    #[test]
    fn seed_attach_upstream_rolls_back_when_the_block_cannot_be_resolved() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let (target_id, block_id) = seed_target_blocked_on_upstream(&j, "tar");
        j.conn()
            .execute_batch(
                "CREATE TEMP TRIGGER boom BEFORE UPDATE ON blocks \
                 BEGIN SELECT RAISE(ABORT, 'boom'); END",
            )
            .unwrap();

        let ctx = ctx_with_data_dirs(&j, dirs.clone());
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "GPL-3.0-or-later",
            "verify":       "none",
        }));
        assert!(tool_text(&v).contains("boom"), "{v}");
        assert!(j.get_target(&target_id).unwrap().unwrap().recipe_path.is_none());
        assert_eq!(
            j.get_block(&block_id).unwrap().unwrap().state,
            crate::model::BlockState::Open
        );
        let left = std::fs::read_dir(dirs.candidates.join("tar")).map(|d| d.count()).unwrap_or(0);
        assert_eq!(left, 0);

        j.conn().execute_batch("DROP TRIGGER temp.boom").unwrap();
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "GPL-3.0-or-later",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], false, "{v}");
    }

    #[test]
    fn a_second_attach_does_not_overwrite_the_first() {
        let j = fresh();
        let (target_id, _) = seed_target_blocked_on_upstream(&j, "tar");
        j.attach_upstream_recipe(&target_id, "/first", "u1", None, "a", "r").unwrap();
        assert!(j.attach_upstream_recipe(&target_id, "/second", "u2", None, "b", "r").is_err());
        let t = j.get_target(&target_id).unwrap().unwrap();
        assert_eq!(t.recipe_path.as_deref(), Some("/first"));
        assert_eq!(t.upstream, "u1");
    }

    #[test]
    fn seed_attach_upstream_refuses_when_license_hint_missing() {
        // license_hint is a required arg; the tool must refuse
        // when it is absent or whitespace-only. The scaffolder
        // would refuse too, but failing at the MCP boundary is
        // both faster and produces a clearer error than the
        // generic "fetch+write" wrapper message.
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (target_id, _block_id) = seed_target_blocked_on_upstream(&j, "tar");

        let ctx = ctx_with_data_dirs(&j, dirs);
        // Case 1: license_hint omitted entirely.
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        let msg = tool_text(&v);
        assert!(msg.contains("license_hint"), "{msg}");

        // Case 2: license_hint set to whitespace.
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "   ",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        let msg = tool_text(&v);
        assert!(msg.contains("license_hint"), "{msg}");
    }

    #[test]
    fn seed_attach_upstream_refuses_when_target_already_has_recipe_path() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let c = j.insert_closure(&crate::rows::NewClosure {
            name: "stage1".into(),
            spec_path: "x".into(),
        }).unwrap();
        let t = j.insert_target(&crate::rows::NewTarget {
            closure_id: c,
            name: "tar".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some("/abs/tar".into()),
        }).unwrap();
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("already has a recipe_path"));
    }

    #[test]
    fn seed_attach_upstream_refuses_when_target_terminal() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        // Force terminal state.
        j.abandon_target(&t, "auke", "no longer needed").unwrap();
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("terminal state"));
    }

    #[test]
    fn license_attach_is_retired() {
        // The agent-callable attach path was the trust hole: a
        // submitting agent could fabricate an aggregate without
        // scanning anything. Scans are daemon-recorded now (runner
        // pre-build gate / `designer license-gaps --scan`); the
        // tool must stay gone.
        let j = fresh();
        let v = call(&j, "license_attach", json!({
            "recipe": "libbsd",
            "scan_id": "01KTDMPGCJ4BF90K8G4N2EREM7",
            "aggregate": "MIT",
            "decided_by": "auke",
        }));
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
        assert!(
            v["error"]["message"].as_str().unwrap().contains("unknown tool"),
            "{v}"
        );
    }

    #[test]
    fn the_http_route_attaches_only_http_urls_and_the_local_transport_keeps_file() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let (target_id, _) = seed_target_blocked_on_upstream(&j, "tar");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let args = |url: &str, sig: Option<&str>| {
            let mut a = json!({
                "target_id": target_id.as_str(),
                "upstream_url": url,
                "license_hint": "MIT",
                "verify": "none",
            });
            if let Some(s) = sig {
                a["verify"] = json!("gpg");
                a["pubkey"] = json!("k");
                a["sig_url"] = json!(s);
            }
            a
        };

        for (url, sig) in [
            (tarball_url.as_str(), None),
            ("FILE:///etc/passwd", None),
            ("http://example.invalid/x.tar.gz", Some(tarball_url.as_str())),
        ] {
            let e = seed_attach_upstream_as(&ctx, &args(url, sig), "agent").unwrap_err();
            assert!(e.contains("must be an http:// or https:// URL"), "{url} {sig:?}: {e}");
        }
        assert!(j.get_target(&target_id).unwrap().unwrap().recipe_path.is_none());

        let e = seed_attach_upstream_as(&ctx, &args("HTTPS://127.0.0.1:1/x.tar.gz", None), "agent")
            .unwrap_err();
        assert!(e.starts_with("fetch+write"), "{e}");

        let mut local = args(&tarball_url, None);
        local["decided_by"] = json!("auke");
        let v = call_with_ctx(&ctx, "seed_attach_upstream", local);
        assert_ne!(v["result"]["isError"], json!(true), "{}", tool_text(&v));
        assert!(j.get_target(&target_id).unwrap().unwrap().recipe_path.is_some());
    }

    #[test]
    fn seed_attach_upstream_refuses_when_no_data_dir() {
        let j = fresh();
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        let v = call(&j, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("data dir"));
    }

    #[test]
    fn seed_attach_upstream_rejects_invalid_verify_mode() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "yolo",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("verify"));
    }

    #[test]
    fn seed_attach_upstream_unknown_target_is_tool_error() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    "01NOPE00000000000000000000",
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    #[test]
    fn seed_attach_upstream_verify_gpg_without_pubkey_refuses() {
        // verify="gpg" requires the `pubkey` arg -- the per-recipe
        // trust model means the agent supplies the maintainer's
        // ASCII-armored key inline. Without it, the tool must
        // refuse with a clearly-actionable message.
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "gpg",
            // no `pubkey` -- this is the refusal we're asserting.
        }));
        assert_eq!(v["result"]["isError"], true);
        let msg = tool_text(&v);
        assert!(msg.contains("pubkey"), "{msg}");
        assert!(msg.contains("upstream-key.asc"), "{msg}");
    }

    #[test]
    fn seed_attach_upstream_verify_gpg_with_pubkey_writes_recipe_with_key() {
        // End-to-end: agent supplies the maintainer's pubkey via
        // the `pubkey` MCP arg; the resulting candidate dir
        // contains the recipe AND the pubkey file. No global
        // keyring involved.
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder, StandaloneSignature};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::crypto::sym::SymmetricKeyAlgorithm;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{CompressionAlgorithm, PublicKeyTrait, SecretKeyTrait};
        use smallvec::smallvec;

        // Mint a fresh keypair (no global keyring -- the pubkey
        // travels with this attach call only).
        let mut rng = rand::thread_rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::EdDSALegacy)
            .can_sign(true)
            .primary_user_id("mcp per-recipe test <t@example.invalid>".into())
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
            .build()
            .unwrap();
        let secret = params.generate(&mut rng).unwrap();
        let signed_secret = secret.sign(&mut rng, String::new).unwrap();
        let signed_public = signed_secret.public_key();
        let signed_public = signed_public
            .sign(&mut rng, &signed_secret, String::new)
            .unwrap();
        let armored_pub = signed_public
            .to_armored_string(ArmorOptions::default())
            .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();

        let body = b"GNU-style upstream tarball bytes\n";
        let src = tmp.path().join("foo-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let mut cfg = SignatureConfig::v4(
            SignatureType::Binary,
            signed_secret.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
            std::time::SystemTime::now().into(),
        ))];
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::Issuer(signed_secret.key_id()))];
        let sig = cfg
            .sign(&signed_secret, String::new, std::io::Cursor::new(&body[..]))
            .unwrap();
        let sig_armored = StandaloneSignature::new(sig)
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        std::fs::write(tmp.path().join("foo-1.0.tar.gz.sig"), sig_armored).unwrap();

        let j = fresh();
        let (target_id, block_id) = seed_target_blocked_on_upstream(&j, "foo");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": format!("file://{}", src.display()),
            "decided_by":   "auke",
            "license_hint": "GPL-3.0-or-later",
            "verify":       "gpg",
            "pubkey":       armored_pub,
        }));
        let body_json = payload(&v);
        let recipe_path = body_json["recipe_path"]
            .as_str()
            .unwrap_or_else(|| panic!("expected recipe_path; got {v:?}"));
        // Pubkey lives in the recipe -- per-recipe trust.
        let key_in_recipe = std::path::Path::new(recipe_path).join("upstream-key.asc");
        assert!(
            key_in_recipe.exists(),
            "expected upstream-key.asc inside the candidate dir; not found"
        );
        let stored = std::fs::read_to_string(&key_in_recipe).unwrap();
        assert!(stored.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        // Block resolved as a side effect.
        let block = j.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.state, crate::model::BlockState::Resolved);
    }

}
