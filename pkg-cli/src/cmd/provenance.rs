//! `pkg provenance verify` -- the record-and-completeness half of the
//! offline-repro verifier (docs/design/buildroot-attestation.md "The
//! consumer"). Given a published pkg-meta it reads the signed provenance
//! record its stub points at, verifies the signature over the canonical
//! body, confirms the pkg-meta is bound in the record's signed `[[output]]`
//! (never trust the stub pointer alone), and checks that every pinned
//! `[[input]]` is present and hash-intact -- payload blob and source
//! pkg-meta both. That is "can this be reproduced offline, and is its
//! provenance sound?"; `rebuild` then re-runs the build and diffs payloads.
//!
//! Inputs span repos (the floor is `Buildroot-1.5`, the overlay `Base`), so
//! each input resolves against the sibling repo named on the `InputRef`,
//! under the parent of the global `--repo` root.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::cli::{ProvDownloadSourcesArgs, ProvRebuildArgs, ProvVerifyArgs};
use crate::cmd::{Ctx, Error};
use crate::common::verbose;

/// A provenance record whose signature and output-binding to a specific
/// pkg-meta have already been checked. The shared trust prologue of
/// [`verify`] and [`rebuild`]: neither may act on a record until the
/// signature holds over the canonical body AND the target pkg-meta appears
/// in the signed `[[output]]` (trusting the stub pointer alone admits a
/// manifest -> wrong-provenance confusion).
struct VerifiedRecord {
    manifest: pkg_format::Manifest,
    record: pkg_format::provenance::Record,
    record_sha: String,
    signed_by: String,
}

/// Record fields become cache paths and license-corpus file names, so a
/// record naming `..` or an absolute path is refused before anything is
/// fetched or written.
fn validate_paths(record: &pkg_format::provenance::Record) -> Result<(), Error> {
    let unsafe_field = |what: &str, v: &str| {
        Err(prov(format!("record names an unsafe path component in {what}: {v:?}")))
    };
    for lr in &record.license_ref {
        if !repo_layout::is_safe_path_component(&lr.spdx) {
            return unsafe_field("license_ref.spdx", &lr.spdx);
        }
    }
    for i in &record.input {
        for (what, v) in [
            ("input.repo", &i.repo),
            ("input.name", &i.name),
            ("input.version", &i.version),
            ("input.arch", &i.arch),
        ] {
            if !repo_layout::is_safe_path_component(v) {
                return unsafe_field(what, v);
            }
        }
        let encoded = repo_layout::encode_subpkg_path(&i.subpkg);
        if encoded.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
            return unsafe_field("input.subpkg", &i.subpkg);
        }
    }
    Ok(())
}

/// What the target pkg-meta has to be before a record may speak for it: the
/// installed build itself for a NAME, or signed by a trusted key for a PATH.
struct Anchor<'a> {
    installed: Option<&'a pkg_format::Manifest>,
    trusted: &'a BTreeSet<String>,
}

/// Keys a PATH target's pkg-meta may be signed by: every key an installed
/// package is signed with, plus `--trust-key`.
fn trusted_signers(ctx: &Ctx, extra: &[String]) -> Result<BTreeSet<String>, Error> {
    let mut keys = match pkg_state::open_readonly(&ctx.state_root) {
        Ok(state) => crate::common::offline_pins::PinsFile::keys_of(state.list().map(|(_, m)| m)),
        Err(_) => BTreeSet::new(),
    };
    for k in extra {
        pkg_sign::decode_pubkey(k).map_err(|e| prov(format!("--trust-key {k}: {e}")))?;
        keys.insert(k.clone());
    }
    Ok(keys)
}

fn check_anchor(manifest: &pkg_format::Manifest, meta_path: &Path, anchor: &Anchor) -> Result<(), Error> {
    let s = &manifest.signature;
    let key = pkg_sign::decode_pubkey(&s.public_key)
        .map_err(|e| prov(format!("pkg-meta {} public_key: {e}", meta_path.display())))?;
    let sig = pkg_sign::Signature::from_hex(&s.value)
        .map_err(|e| prov(format!("pkg-meta {} signature: {e}", meta_path.display())))?;
    pkg_sign::verify(&key, manifest, &sig)
        .map_err(|e| prov(format!("pkg-meta {} signature INVALID: {e}", meta_path.display())))?;
    match anchor.installed {
        Some(m) => {
            let same = pkg_format::canonical_bytes(m) == pkg_format::canonical_bytes(manifest)
                && m.signature == manifest.signature;
            if !same {
                // A cached copy that disagrees must not be reused next run.
                if meta_path.starts_with(provenance_cache_dir()) {
                    let _ = std::fs::remove_file(meta_path);
                }
                return Err(prov(format!(
                    "pkg-meta {} is not the build installed here; refusing to anchor on it",
                    meta_path.display()
                )));
            }
        }
        None if !anchor.trusted.contains(&s.public_key) => {
            return Err(prov(format!(
                "pkg-meta {} is signed by {}, which is not a trusted signer \
                 (no installed package is signed by it; pass --trust-key)",
                meta_path.display(),
                s.public_key
            )));
        }
        None => {}
    }
    Ok(())
}

fn load_verified_record(root: &Path, meta_path: &Path, anchor: &Anchor) -> Result<VerifiedRecord, Error> {
    // The target whose provenance we are anchoring on.
    let manifest = read_manifest(meta_path)?;
    check_anchor(&manifest, meta_path, anchor)?;
    let p = &manifest.package;

    // 1. Stub beside the pkg-meta -> record sha.
    let stub_path = meta_path.with_file_name("provenance.toml");
    let stub_text = read_to_string(&stub_path)?;
    let stub = pkg_format::provenance::parse_stub(&stub_text)
        .map_err(|e| prov(format!("parse stub {}: {e}", stub_path.display())))?;
    let record_sha = stub
        .provenance
        .record_sha()
        .ok_or_else(|| {
            prov(format!(
                "stub {} record pointer is not `sha256:<hex>`",
                stub_path.display()
            ))
        })?
        .to_string();

    // 2. Record blob + integrity: the blob must hash to the sha the stub names.
    let blob_path = repo_layout::provenance_path(root, &record_sha)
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

    // 3. Schema upper bound. The round-trip check below already fails closed
    //    on a future record that adds FIELDS -- the parse drops them and the
    //    bytes stop matching. What it cannot catch is a bump that changes the
    //    MEANING of bytes this build already models: schema 7 populated an
    //    existing field on every record instead of only some, and round-trips
    //    perfectly against a schema-6 reader that draws the old conclusion
    //    from it. That is the case `buildroot-attestation.md` ("Replayer
    //    schema bound") requires refusing, and refusing loudly: a client fleet
    //    that proceeds on a partial reading reports the next bump as a wave of
    //    reproducibility failures rather than as its own staleness.
    //
    //    Checked before the round-trip so a too-new record says so plainly
    //    instead of surfacing as "carries content this build does not model",
    //    which sends the reader looking for tampering.
    if record.buildroot.schema > pkg_format::provenance::SCHEMA {
        return Err(prov(format!(
            "record {} is schema {}, and this pkg understands at most schema {}. \
             Refusing rather than reading it partially: a newer schema can change \
             what fields this build already models are taken to mean, so any verdict \
             here -- including a divergence report -- would be about this client being \
             out of date, not about the package. Upgrade pkg.",
            blob_path.display(),
            record.buildroot.schema,
            pkg_format::provenance::SCHEMA,
        )));
    }

    // 4. The parsed record must BE the stored artifact.
    //
    //    The signature below is checked over `canonical_bytes()`, which is
    //    a re-serialization of what parsing produced -- and the provenance
    //    types accept unknown keys (deliberately: that tolerance is how
    //    schema 1..5 records still parse). So anything this build does not
    //    model is dropped on the way in and never reaches the bytes the
    //    signature covers: a record can carry content the signature does
    //    not attest to. The blob sha above binds stub -> blob, but an
    //    attacker holding both writes a stub for the tampered blob.
    //
    //    Re-serializing and comparing closes it. If these agree byte for
    //    byte, then verifying the re-serialization IS verifying the stored
    //    artifact. If they disagree the record contains something this
    //    build cannot see, and a verifier that cannot model a record has no
    //    business attesting that it checked it -- so this fails closed,
    //    including for a future schema whose new fields we do not know.
    if record.signed_bytes() != blob {
        return Err(prov(format!(
            "record {} does not round-trip: it carries content this build \
             does not model (unknown keys, or a non-canonical body), which \
             the signature would not cover. Refusing to verify.",
            blob_path.display()
        )));
    }

    // 5. Signature over the canonical (signature-free) body.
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
    // A record is its repo's word about its own package: the key that signed
    // the pkg-meta is the only one that may sign the record for it.
    if sig.public_key != manifest.signature.public_key {
        return Err(prov(format!(
            "record signed by {}, but {}/{} is signed by {}; refusing a record from another signer",
            sig.public_key, p.name, p.subpkg, manifest.signature.public_key
        )));
    }

    validate_paths(&record)?;

    // 5. Output binding: the target pkg-meta must appear in the SIGNED
    // [[output]], by coordinate AND payload hash.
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

    let signed_by = sig.public_key.clone();
    Ok(VerifiedRecord {
        manifest,
        record,
        record_sha,
        signed_by,
    })
}

pub fn verify(ctx: &Ctx, args: ProvVerifyArgs) -> Result<(), Error> {
    let target = resolve_target(ctx, &args.target)?;
    let root = &target.root;
    let meta_path = &target.meta_path;

    let VerifiedRecord {
        manifest,
        record,
        record_sha,
        signed_by,
    } = load_verified_record(root, meta_path, &target.anchor(&trusted_signers(ctx, &args.trust_key)?))?;
    let p = &manifest.package;

    // 6. Every pinned input present + hash-intact, resolved against its repo.
    let total = record.input.len();
    verbose::log(2, format!("provenance: record signed, checking {total} pinned input(s)"));
    let mut problems: Vec<String> = Vec::new();
    for input in &record.input {
        let input_root = repo_root_for(root, &input.repo);

        // Payload blob (content-addressed under the input's repo).
        match repo_layout::data_path(&input_root, &input.payload_sha256) {
            Ok(dp) => match read(&dp) {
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
        match read(&mp) {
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

    // Upstream source-signature attestations stamped into the record: a
    // source whose bytes carried a good detached signature at pin time
    // (verified once, never re-checked at build). Displayed here so the
    // signed provenance is human-inspectable alongside reproduction.
    let signed_sources = record
        .sources
        .iter()
        .filter(|s| !s.verified_by.is_empty())
        .count();

    if ctx.json {
        let sources: Vec<_> = record
            .sources
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "sha256": s.sha256,
                    "verified_by": s.verified_by,
                    "key_fpr": s.key_fpr,
                    "sig_created": s.sig_created,
                })
            })
            .collect();
        let v = serde_json::json!({
            "ok": true,
            "meta": meta_path.display().to_string(),
            "record": record_sha,
            "signed_by": signed_by,
            "output_bound": true,
            "inputs_total": total,
            "inputs_verified": total,
            "buildroot_repo": record.buildroot.buildroot_repo,
            "sources_total": record.sources.len(),
            "sources_signature_verified": signed_sources,
            "sources": sources,
            "builder": record.buildroot.builder,
            "builder_version": record.buildroot.builder_version,
            "probe_policy_sha256": record.buildroot.probe_policy_sha256,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!(
            "verified {}/{} {}-{}.{}",
            p.name, p.subpkg, p.version, p.release, p.arch
        );
        println!("  record         {record_sha}");
        println!("  signed_by      {signed_by}");
        println!("  buildroot      {}", record.buildroot.buildroot_repo);
        println!("  output bound   yes");
        println!("  inputs         {total} present + hash-intact");
        println!(
            "  sources        {} ({signed_sources} signature-verified)",
            record.sources.len()
        );
        for line in source_attestation_lines(&record.sources) {
            println!("    {line}");
        }
        println!("  builder        {}", builder_identity(&record.buildroot));
        println!("  probe policy   {}", policy_identity(&record.buildroot));
    }
    Ok(())
}

/// `<builder> <version>` for a schema-6 record. Pre-schema-6 records carry
/// neither, and say so rather than rendering an empty pair: "unknown" is the
/// honest reading, because those builds happened before anything recorded it.
fn builder_identity(h: &pkg_format::provenance::Header) -> String {
    match (h.builder.as_str(), h.builder_version.as_str()) {
        ("", "") => "unknown (record predates schema 6)".to_string(),
        (b, "") => format!("{b} (version unrecorded)"),
        ("", v) => format!("unknown builder, version {v}"),
        (b, v) => format!("{b} {v}"),
    }
}

/// The flag contract a build ran under. Schema 7 always pins it, so an empty
/// `probe_policy_sha256` is legacy and never a complete answer. On a schema-6
/// record it meant the build used the compiled-in default at the recorded
/// builder version -- but that default is not fixed across versions, so it is
/// an unverifiable claim rather than the settled one schema 6 took it for. On
/// an older record nothing was recorded at all. The three must not read the
/// same.
fn policy_identity(h: &pkg_format::provenance::Header) -> String {
    if !h.probe_policy_sha256.is_empty() {
        return format!("{} (policies/)", abbrev(&h.probe_policy_sha256));
    }
    if h.schema >= 7 {
        "MALFORMED: schema 7 pins every policy".to_string()
    } else if h.schema == 6 {
        "builtin default, unpinned (schema 6, unverifiable)".to_string()
    } else {
        "unrecorded (record predates schema 6)".to_string()
    }
}

/// Render one `verify` text line per source: `<name> <sha-abbrev>` plus
/// either `<method> <key_fpr> (created <t>)` when the source carried a
/// pin-time signature attestation, or `unsigned` when it did not. Pure so
/// the formatting is unit-testable without capturing stdout.
fn source_attestation_lines(sources: &[pkg_format::provenance::SourceEntry]) -> Vec<String> {
    sources
        .iter()
        .map(|s| {
            if s.verified_by.is_empty() {
                format!("{:<12} {}  unsigned", s.name, abbrev(&s.sha256))
            } else {
                let created = s
                    .sig_created
                    .as_deref()
                    .map(|c| format!(" (created {c})"))
                    .unwrap_or_default();
                format!(
                    "{:<12} {}  {} {}{created}",
                    s.name,
                    abbrev(&s.sha256),
                    s.verified_by,
                    s.key_fpr
                )
            }
        })
        .collect()
}

/// The (name, sha256) sources a record attests: the schema-3 `[[source]]` list,
/// or the primary `[recipe].source_sha256` for legacy records.
fn record_sources(record: &pkg_format::provenance::Record) -> Vec<(String, String)> {
    if !record.sources.is_empty() {
        record.sources.iter().map(|s| (s.name.clone(), s.sha256.clone())).collect()
    } else if repo_layout::is_valid_sha256_hex(&record.recipe.source_sha256) {
        vec![(record.recipe.name.clone(), record.recipe.source_sha256.clone())]
    } else {
        Vec::new()
    }
}

/// `pkg provenance download-sources` -- fetch the upstream source archives a
/// published package was built from: anchored on the same signed,
/// output-bound record as [`verify`], each source blob sha-verified before it
/// is written into `--out`.
pub fn download_sources(ctx: &Ctx, args: ProvDownloadSourcesArgs) -> Result<(), Error> {
    let target = resolve_target(ctx, &args.target)?;
    let root = &target.root;
    let meta_path = &target.meta_path;
    let VerifiedRecord { record, record_sha, .. } = load_verified_record(root, meta_path, &target.anchor(&trusted_signers(ctx, &args.trust_key)?))?;

    let sources = record_sources(&record);
    if sources.is_empty() {
        return Err(prov(format!(
            "record {record_sha} names no downloadable source (no [[source]] and \
             no valid [recipe].source_sha256)"
        )));
    }

    std::fs::create_dir_all(&args.out).map_err(|source| Error::Io {
        path: args.out.clone(),
        source,
    })?;

    let mut written: Vec<(String, String, PathBuf)> = Vec::new();
    let mut used_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (name, sha) in &sources {
        let blob_path = repo_layout::sources_path(root, sha)
            .map_err(|e| prov(format!("sources path for {sha}: {e}")))?;
        let bytes = read(&blob_path).map_err(|_| {
            prov(format!(
                "source {} MISSING from sources/ ({})",
                abbrev(sha),
                blob_path.display()
            ))
        })?;
        let got = sha256_hex(&bytes);
        if got != *sha {
            return Err(prov(format!(
                "source {name} corrupt: want {} got {}",
                abbrev(sha),
                abbrev(&got)
            )));
        }
        // Prefer the recipe source name; fall back to the sha on a collision or
        // an empty/unsafe name so two sources never clobber one file.
        let fname = if !name.is_empty()
            && repo_layout::is_safe_path_component(name)
            && used_names.insert(name.clone())
        {
            name.clone()
        } else {
            sha.clone()
        };
        let dest = args.out.join(&fname);
        std::fs::write(&dest, &bytes).map_err(|source| Error::Io {
            path: dest.clone(),
            source,
        })?;
        written.push((name.clone(), sha.clone(), dest));
    }

    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "meta": meta_path.display().to_string(),
            "record": record_sha,
            "count": written.len(),
            "sources": written.iter().map(|(n, s, p)| serde_json::json!({
                "name": n,
                "sha256": s,
                "path": p.display().to_string(),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!(
            "downloaded {} source(s) to {}",
            written.len(),
            args.out.display()
        );
        for (n, s, p) in &written {
            println!("  {n:16} {} -> {}", abbrev(s), p.display());
        }
    }
    Ok(())
}

/// A resolved provenance target: the repo `root` to anchor path building on,
/// the target `meta_path`, and (for a remote target) the fetcher guard whose
/// lifetime keeps on-demand fetching live for the command.
struct Target {
    root: PathBuf,
    meta_path: PathBuf,
    /// The installed build, for a target named rather than given as a path.
    installed: Option<pkg_format::Manifest>,
    _guard: Option<FetcherGuard>,
}

impl Target {
    fn anchor<'a>(&'a self, trusted: &'a BTreeSet<String>) -> Anchor<'a> {
        Anchor { installed: self.installed.as_ref(), trusted }
    }
}

/// Resolve `target` to a pkg-meta plus the repo root to read provenance under.
/// An existing file is that pkg-meta directly. Otherwise `target` is an
/// installed package NAME: its current build's pkg-meta is located from the
/// installed N-V-R -- first locally under `--repo` (the server host, or a
/// client that mirrored it), else fetched on demand from a configured repo
/// server into a local cache tree. Any output of a build shares one provenance
/// record, so the preferred installed subpkg (`bin` first) is a fine anchor.
fn resolve_target(ctx: &Ctx, target: &str) -> Result<Target, Error> {
    let as_path = Path::new(target);
    // An explicit path (contains a separator) that exists is a pkg-meta on
    // disk, used verbatim. A bare word is treated as an installed package NAME
    // first, so a stray same-named file in the cwd (`./attr`) never shadows the
    // installed `attr` package.
    if target.contains(std::path::MAIN_SEPARATOR) && as_path.is_file() {
        return Ok(Target {
            root: ctx.repo_dir.clone(),
            meta_path: as_path.to_path_buf(),
            installed: None,
            _guard: None,
        });
    }

    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let mut installed: Vec<(String, pkg_format::Manifest)> = state
        .list()
        .filter(|(id, _)| id.name == target)
        .map(|(id, m)| (id.subpkg.clone(), m.clone()))
        .collect();
    if installed.is_empty() {
        // Not installed -- fall back to a bare pkg-meta filename in the cwd.
        if as_path.is_file() {
            return Ok(Target {
                root: ctx.repo_dir.clone(),
                meta_path: as_path.to_path_buf(),
                installed: None,
                _guard: None,
            });
        }
        return Err(Error::Resolve(format!(
            "{target} is not an installed package name nor a pkg-meta path"
        )));
    }
    installed.sort_by_key(|(sub, _)| (sub != "bin", sub.clone()));

    // Local first.
    for (subpkg, m) in &installed {
        let p = &m.package;
        let meta = repo_layout::pkgs_path(
            &ctx.repo_dir,
            &p.name,
            subpkg,
            &p.version,
            p.release.into(),
            &p.arch,
        );
        if meta.is_file() && meta.with_file_name("provenance.toml").is_file() {
            return Ok(Target {
                root: ctx.repo_dir.clone(),
                meta_path: meta,
                installed: Some(m.clone()),
                _guard: None,
            });
        }
    }

    // Remote: fetch from a configured repo server on demand. Probe each repo
    // (Base/Common/...) for the anchor pkg-meta; the one that serves it is the
    // publisher, and its base URL also reaches the sibling input repos. The
    // cache is per-user (not under root-owned --state-root) so this works
    // without sudo.
    let (subpkg, m) = &installed[0];
    let p = &m.package;
    let tree_root = provenance_cache_dir();
    let mut tried = Vec::new();
    // Every configured repo's name -> its own base URL, handed to each
    // candidate fetcher so a record's `[[input]].repo` resolves to the right
    // server path rather than being appended to this repo's base.
    let repo_urls: BTreeMap<String, String> = ctx
        .configured
        .iter()
        .filter_map(|c| c.url.as_deref().map(|u| (c.name.clone(), u.trim_end_matches('/').to_string())))
        .collect();
    for cfg in &ctx.configured {
        let Some(url) = cfg.url.as_deref() else { continue };
        let (base, _seg) = split_repo_url(url);
        // Key the cache tree by the repo's configured NAME, not the URL's last
        // segment: a record names its inputs by name, and `repo_root_for`
        // matches a sibling directory by leaf. Naming the tree after the URL
        // segment (`Base`) leaves an input naming `Sandcastle-Base` pointing
        // at a directory that does not exist and a URL that 404s.
        let name = cfg.name.clone();
        if name.is_empty() {
            continue;
        }
        tried.push(name.clone());
        verbose::log(
            2,
            format!("provenance: probing {name} for {}/{} {}-{}.{}", p.name, subpkg, p.version, p.release, p.arch),
        );
        let root = tree_root.join(&name);
        let meta_path = repo_layout::pkgs_path(
            &root,
            &p.name,
            subpkg,
            &p.version,
            p.release.into(),
            &p.arch,
        );
        let fetcher = Fetcher {
            tree_root: tree_root.clone(),
            base_url: base,
            repo_urls: repo_urls.clone(),
        };
        // Already cached from a prior run, or fetch it now. A real fetch/write
        // failure (network, or an unwritable cache) is surfaced -- only a clean
        // 404 moves on to the next repo.
        if meta_path.is_file() {
            verbose::log(2, format!("provenance: {}/{} cached from {name}", p.name, subpkg));
            return Ok(Target {
                    root,
                    meta_path,
                    installed: Some(m.clone()),
                    _guard: Some(set_fetcher(fetcher)),
                });
        }
        match fetcher.fetch(&meta_path) {
            Ok(()) => {
                verbose::log(2, format!("provenance: {}/{} fetched from {name}", p.name, subpkg));
                return Ok(Target {
                    root,
                    meta_path,
                    installed: Some(m.clone()),
                    _guard: Some(set_fetcher(fetcher)),
                });
            }
            Err(FetchError::NotFound) => {
                verbose::log(2, format!("provenance: {name} does not carry it"));
                continue;
            }
            Err(FetchError::Other(m)) => {
                return Err(Error::Resolve(format!(
                    "fetching {}/{} {}-{}.{} from {name}: {m}",
                    p.name, subpkg, p.version, p.release, p.arch
                )));
            }
        }
    }

    Err(Error::Resolve(format!(
        "installed {target}: pkg-meta not found locally under {} nor served by any configured \
         repo ({}) at {}/{} {}-{}.{}",
        ctx.repo_dir.display(),
        if tried.is_empty() { "none with a url".to_string() } else { tried.join(", ") },
        p.name,
        subpkg,
        p.version,
        p.release,
        p.arch
    )))
}

/// Split a repo root URL into `(base, repo-name)` -- `http://h:8082/Common` ->
/// `("http://h:8082", "Common")`. A URL with no repo-name path segment yields
/// an empty name (the caller skips it).
fn split_repo_url(url: &str) -> (String, String) {
    let trimmed = url.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((base, name)) if base.contains("://") && !name.is_empty() => {
            (base.to_string(), name.to_string())
        }
        _ => (trimmed.to_string(), String::new()),
    }
}

/// Load the recipe tree the record pins by content address: read the bundle
/// from the local `recipes/<sha>` store, verify its sha, unpack it into a
/// scratch dir, and `UpstreamTree::load` that. Returns the tree plus the
/// scratch tempdir, whose lifetime the caller must hold for the run.
fn load_recipe_from_bundle(
    root: &Path,
    bundle_sha: &str,
) -> Result<(autobuilder_core::UpstreamTree, tempfile::TempDir), Error> {
    let path = repo_layout::recipes_path(root, bundle_sha)
        .map_err(|e| prov(format!("recipe bundle path for {bundle_sha}: {e}")))?;
    let bytes = read(&path)?;
    let actual = recipe_bundle::sha256_hex(&bytes);
    if actual != bundle_sha {
        return Err(prov(format!(
            "recipe bundle at {} hashes to {actual}, record pins {bundle_sha}",
            path.display()
        )));
    }
    let scratch = tempfile::tempdir().map_err(|source| Error::Io {
        path: PathBuf::from("<recipe-bundle-scratch>"),
        source,
    })?;
    recipe_bundle::unpack(&bytes, scratch.path()).map_err(|source| Error::Io {
        path: scratch.path().to_path_buf(),
        source,
    })?;
    let tree = autobuilder_core::UpstreamTree::load(scratch.path())
        .map_err(|e| prov(format!("load recipe from bundle {bundle_sha}: {e}")))?;
    Ok((tree, scratch))
}

/// Read the policy a record pins from the local `policies/<sha>` store,
/// re-verify its content address, and parse it. Split from
/// [`restore_probe_policy`] so every failure mode is testable without touching
/// the set-once process-global that activation writes.
fn load_pinned_policy(
    root: &Path,
    sha: &str,
) -> Result<autobuilder_core::ProbePolicy, Error> {
    let path = repo_layout::policies_path(root, sha)
        .map_err(|e| prov(format!("probe policy path for {sha}: {e}")))?;
    // A bare I/O error here is unhelpful: the reader has no way to know the
    // missing file is a flag policy, why a rebuild needs it, or what to do. This
    // is the dangling-pin case `repo_server` reports as AuxStoreReport::missing,
    // and it is the most likely failure of the whole path -- the record travels
    // with the package, the policy blob only exists in the repo that built it.
    if !path.exists() {
        return Err(prov(format!(
            "record pins probe policy {sha} but {} is absent. That policy is the \
             flag contract the build ran under; rebuilding without it would compile \
             with different flags than the record attests, so this refuses rather \
             than falling back to the built-in default. Fetch the blob from the \
             repo that published this record (policies/{}/{}/{sha}).",
            path.display(),
            &sha[..2],
            &sha[2..4]
        )));
    }
    let bytes = read(&path)?;
    let actual = recipe_bundle::sha256_hex(&bytes);
    if actual != sha {
        return Err(prov(format!(
            "probe policy at {} hashes to {actual}, record pins {sha}",
            path.display()
        )));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| prov(format!("probe policy {sha} is not valid UTF-8: {e}")))?;
    autobuilder_core::ProbePolicy::parse(text)
        .map_err(|e| prov(format!("probe policy {sha} does not parse: {e}")))
}

/// Restore the flag policy the build ran under, so replay compiles with the
/// same contract instead of falling through to the compiled-in default.
///
/// Without this the replayer is guaranteed to diverge from the build whenever
/// the operator's `probes.toml` differs from the builtin -- silently, because
/// `ProbePolicy::active()` has a safe default and never reports that it was
/// used in place of something. That is the hazard
/// `docs/design/buildroot-attestation.md` documents ("Probe policy is an
/// unpinned input, and it is already diverged").
///
/// The cases are distinct and only one is an error:
///
/// - **A pinned sha equal to our own builtin's fingerprint** -- `active()`
///   already returns exactly those bytes, so there is nothing to load and no
///   blob to fetch. This is what keeps ordinary replay offline-capable now that
///   schema 7 pins the builtin like every other policy, and it fails safe: a
///   verifier whose builtin has drifted does not match and falls to the next
///   case, which is the whole point of pinning it.
/// - **Any other pinned sha** -- read `policies/<sha>`, re-verify the content
///   address, parse and activate. A missing or corrupt blob is fatal: the
///   record says which flags built this, and quietly compiling with different
///   ones is the exact bug this exists to close.
/// - **Empty** -- legacy. On schema 1-5 nothing was ever recorded; on schema 6
///   it meant "the compiled-in default at the recorded `builder_version`",
///   which replay cannot verify, because that default is not fixed across
///   versions. Both warn rather than fail: those records are still worth
///   rebuilding, and refusing them helps no one. Schema 7 cannot produce one.
fn restore_probe_policy(root: &Path, header: &pkg_format::provenance::Header) -> Result<(), Error> {
    let sha = header.probe_policy_sha256.as_str();
    if sha.is_empty() {
        eprintln!(
            "rebuild: record (schema {}) pins no probe policy -- replaying with the \
             compiled-in default, which may differ from the flags this was built with",
            header.schema
        );
        return Ok(());
    }

    // The builtin is pinned from schema 7 on, so the overwhelmingly common
    // replay names a policy this binary already has. Short-circuiting keeps it
    // from needing a `policies/` blob it would only compare against itself.
    if sha == autobuilder_core::ProbePolicy::builtin().fingerprint() {
        eprintln!(
            "rebuild: record pins probe policy {} -- the compiled-in default, already active",
            abbrev(sha)
        );
        return Ok(());
    }

    let policy = load_pinned_policy(root, sha)?;

    // Set-once per process. pkg-cli never activates a policy elsewhere, so a
    // refusal means this ran twice; treat it as a bug rather than replaying
    // under whichever policy happened to win.
    if !autobuilder_core::ProbePolicy::set_active(policy) {
        let active = autobuilder_core::ProbePolicy::active().fingerprint();
        if active != sha {
            return Err(prov(format!(
                "probe policy already active ({active}) and differs from the pinned {sha}"
            )));
        }
    }
    eprintln!("rebuild: restored probe policy {} from policies/", abbrev(sha));
    Ok(())
}

/// The package-level target arch to replay a record under.
///
/// `arch_detect::subpackage_arch` stamps a subpackage with this value whenever
/// it finds arch magic among that subpackage's files, so getting it wrong
/// renames every arch-bearing output the replay emits. `[[output]]` is sorted
/// by subpackage name, which makes the first entry alphabetical rather than
/// representative: reading the arch off it replays a package whose first
/// subpackage is `data` -- 147 of the 1474 currently published -- under
/// `noarch`, and re-emits its `lib`, `debug` and `staticdev` as `noarch` too.
/// That reports as a wholesale MISSING/EXTRA divergence even when every
/// payload byte matches, which is worse than an error: it looks like a
/// reproducibility failure and is not one.
///
/// Every arch-bearing output of a build carries that build's one target arch,
/// so the first non-`noarch` output names it. A package with no arch-bearing
/// output has no arch to recover, and needs none: nothing in its tree carries
/// arch magic, so `subpackage_arch` never reaches for this value.
///
/// This remains the inference `docs/design/buildroot-attestation.md` flags
/// under "Stop inferring build configuration from build output" -- build
/// configuration recovered from build results. The real fix is a target arch
/// in the record header; until a schema carries one, this at least reads the
/// outputs correctly instead of trusting their sort order.
fn record_target_arch(outputs: &[pkg_format::provenance::OutputRef]) -> String {
    outputs
        .iter()
        .map(|o| o.arch.as_str())
        .find(|a| *a != "noarch")
        .or_else(|| outputs.first().map(|o| o.arch.as_str()))
        .unwrap_or("x86_64")
        .to_string()
}

/// `pkg provenance rebuild` -- materialize the record's pinned `[[input]]` set
/// into a fresh sysroot, re-run the recipe build in the sandbox, and compare
/// each rebuilt payload against the record's signed `[[output]]`. The
/// sysroot does not get the worker's `systemd-sysusers --root` pass, so a
/// divergence only in passwd/group-reading output may be that gap.
pub fn rebuild(ctx: &Ctx, args: ProvRebuildArgs) -> Result<(), Error> {
    // Target is a pkg-meta PATH when it names an existing file, else an
    // installed package NAME whose build we locate -- locally under --repo, or
    // fetched on demand from a configured repo server. That is what makes
    // `pkg provenance rebuild bash` work: the client already knows bash's
    // installed N-V-R, and the input sysroot + recipe bundle stream from the
    // server as needed.
    let target = resolve_target(ctx, &args.target)?;
    let root = &target.root;
    let meta_path = &target.meta_path;

    let VerifiedRecord {
        manifest: _,
        record,
        record_sha,
        signed_by,
    } = load_verified_record(root, meta_path, &target.anchor(&trusted_signers(ctx, &args.trust_key)?))?;

    // Restore the flag contract before anything reads a build plan: every probe
    // renders through ProbePolicy::active(), so activating late would leave the
    // earlier reads on the default.
    restore_probe_policy(root, &record.buildroot)?;

    // The recipe tree supplies the source-archive pins and build spec. Prefer
    // the bundle the record pins by content address (schema 5) so no recipe
    // tree need be handed in; an explicit --recipe overrides it, and a
    // schema-1-4 record with no bundle requires --recipe. `_bundle_scratch`
    // owns the unpacked-bundle tempdir for the run's lifetime.
    let _bundle_scratch;
    let tree = match (&args.recipe, &record.recipe.recipe_bundle_sha256) {
        (Some(dir), _) => autobuilder_core::UpstreamTree::load(dir)
            .map_err(|e| prov(format!("load recipe tree {}: {e}", dir.display())))?,
        (None, Some(bundle_sha)) => {
            let (tree, scratch) = load_recipe_from_bundle(root, bundle_sha)?;
            _bundle_scratch = scratch;
            tree
        }
        (None, None) => {
            return Err(prov(format!(
                "record for {}-{} rel {} pins no recipe_bundle_sha256, so the recipe \
                 cannot be reconstructed offline -- pass --recipe <dir>. (Only builds \
                 that recorded a recipe bundle support recipe-free rebuild; this one \
                 did not, regardless of its record schema.)",
                record.recipe.name, record.recipe.version, record.recipe.release
            )));
        }
    };
    let rh = &tree.recipe.recipe;
    if rh.name != record.recipe.name
        || rh.version != record.recipe.version
        || rh.release != record.recipe.release
    {
        return Err(prov(format!(
            "recipe tree {}-{} rel {} does not match record [recipe] {}-{} rel {}",
            rh.name,
            rh.version,
            rh.release,
            record.recipe.name,
            record.recipe.version,
            record.recipe.release
        )));
    }

    let arch = record_target_arch(&record.output);

    // Scratch layout: sysroot / cache / build all under one work dir, so
    // --keep or the temp cleanup is a single subtree.
    let work = match &args.work {
        Some(w) => {
            super::build::claim_work_dir(w)?;
            w.clone()
        }
        None => default_work_dir(&record_sha),
    };
    let sysroot = work.join("sysroot");
    let cache_root = work.join("cache");
    let build_root = work.join("build");
    for d in [&sysroot, &cache_root, &build_root] {
        std::fs::create_dir_all(d).map_err(|source| Error::Io {
            path: d.clone(),
            source,
        })?;
    }

    eprintln!(
        "rebuild: materializing {} pinned input(s) into {}",
        record.input.len(),
        sysroot.display()
    );
    let closure_manifests = materialize_sysroot(root, &record, &sysroot)?;

    // License-reference corpus: a schema-2 record pins the operator SPDX
    // texts it used, so assemble the corpus from the record (self-contained,
    // offline). Falls back to --license-corpus only for schema-1 records that
    // predate the pinning. An all-bundled build pins nothing -> None.
    let license_reference_dir = match assemble_license_corpus(root, &record, &work)? {
        Some(dir) => Some(dir),
        None => args.license_corpus.clone(),
    };

    // Seed the source cache from the repo's sources/ store so the build
    // reproduces OFFLINE. autobuilder_core::fetch is cache-first: a source blob
    // already at cache_path(sha) is used without a network call, so this avoids
    // fetching each [[source]] from its upstream URL -- which a thin client
    // (offline, or just no DNS for ftp.gnu.org) cannot reach. The whole point
    // of offline repro is to never touch upstream.
    for (_name, sha) in record_sources(&record) {
        let blob = repo_layout::sources_path(root, &sha)
            .map_err(|e| prov(format!("sources path for {sha}: {e}")))?;
        let bytes = read(&blob).map_err(|_| {
            prov(format!("source {} MISSING from sources/ ({})", abbrev(&sha), blob.display()))
        })?;
        let got = sha256_hex(&bytes);
        if got != sha {
            return Err(prov(format!(
                "source {} in sources/ hashes to {} (corrupt)",
                abbrev(&sha),
                abbrev(&got)
            )));
        }
        let dst = autobuilder_core::cache_path(&cache_root, &sha)
            .map_err(|e| prov(format!("source cache path for {sha}: {e}")))?;
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p).map_err(|source| Error::Io { path: p.to_path_buf(), source })?;
        }
        std::fs::write(&dst, &bytes).map_err(|source| Error::Io { path: dst.clone(), source })?;
    }

    let eu_strip_present = sysroot.join("usr/bin/eu-strip").exists();
    let strip = if eu_strip_present {
        autobuilder_core::StripPolicy::SeparateRequired
    } else {
        autobuilder_core::StripPolicy::Separate
    };

    // Ephemeral signing key: manifest signatures do not enter the payload
    // sha256 (the reproduction key), so a throwaway key keeps the rebuild
    // self-contained without touching any real trust root.
    let (_pk, sk) = pkg_sign::generate();
    let config = autobuilder_core::RunConfig {
        work_root: build_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: Some(sysroot.clone()),
        identity_hint: Some(autobuilder_core::PackageIdentity {
            name: record.recipe.name.clone(),
            version: record.recipe.version.clone(),
            release: record.recipe.release,
            arch,
        }),
        closure_manifests,
        strip,
        // Deny action never perturbs successful-build output bytes; match
        // the fleet default to keep any denied syscall behaving as it did.
        seccomp: autobuilder_core::SeccompDenyAction::SoftGap,
        license_reference_dir,
        cve_journal_path: None,
    };

    // Reproduce the original build's debugsrc toggle, pinned in BOTH
    // directions. The toggle drives debugedit's source-path rewrite
    // (DW_AT_comp_dir/DW_AT_name: the sandbox /build prefix ->
    // /usr/src/debug/<name>-<version>), so getting it wrong either way
    // diverges the `debug` subpkg: left off against a debugsrc record the raw
    // /build paths survive, and left on against a record that has no debugsrc
    // output the paths get rewritten that the original never rewrote. Since
    // the fleet default flipped to on, "no debugsrc output" no longer implies
    // the default reproduces it -- a record from a build with the toggle off,
    // or from a floor without debugedit, must replay explicitly off.
    // autobuilder_core reads the toggle from the process env; set it before
    // the build reads it.
    let want_debugsrc = record.output.iter().any(|o| o.subpkg == "debugsrc");
    verbose::log(
        2,
        format!(
            "rebuild: debugsrc {} (the record attests {} debugsrc output)",
            if want_debugsrc { "on" } else { "off" },
            if want_debugsrc { "a" } else { "no" },
        ),
    );
    // SAFETY: no thread exists yet in this process; nothing before
    // autobuilder_core::run spawns one.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("UR_DEBUGSRC", if want_debugsrc { "1" } else { "0" })
    };

    eprintln!("rebuild: re-running {} build in sandbox", record.recipe.name);
    let built = autobuilder_core::run(&tree, &autobuilder_probes::default_probes(), &config, Some(&sk))
        .map_err(|e| prov(format!("rebuild failed: {e}")))?;

    let report = assess(root, &record, &built.manifests);

    if !args.keep {
        // Through remove_tree: the sysroot holds 0555 dirs a plain
        // remove_dir_all cannot empty as a non-root user.
        if let Err(e) = super::build::remove_tree(&work) {
            eprintln!("rebuild: could not remove scratch tree {}: {e}", work.display());
        }
    } else {
        eprintln!("rebuild: kept scratch tree at {}", work.display());
    }

    emit_rebuild_report(ctx, meta_path, &record, &record_sha, &signed_by, report)
}

/// Per-output outcome of a rebuild. The verdict is FULL-MANIFEST: an output
/// counts as reproduced only when its whole pkg-meta reproduces (files, deps,
/// meta, license, payload, ...), not merely its payload sha. The payload sha
/// is still the signed anchor -- it is checked against the record's
/// `[[output]]` (the thing the stage key signed), while the rest of the
/// manifest is compared against the published pkg-meta, which the record's
/// signer also signed.
#[derive(Default)]
struct Outcome {
    /// coord -- whole manifest reproduced (payload anchor + published pkg-meta).
    matched: Vec<String>,
    /// coord + the content delta (payload and/or metadata diverged).
    diverged: Vec<(String, String)>,
    /// coord -- the record's output was not re-emitted by the rebuild.
    missing: Vec<String>,
    /// coord -- the rebuild emitted a subpackage the record never attested.
    extra: Vec<String>,
    /// coord -- payload anchor matched but the published pkg-meta was absent,
    /// so the full manifest could not be compared (repo anomaly, not a pass).
    unverified: Vec<String>,
}

fn coord_of(name: &str, subpkg: &str, version: &str, release: u32, arch: &str) -> String {
    format!("{name}/{subpkg} {version}-{release}.{arch}")
}

fn assess(
    root: &Path,
    record: &pkg_format::provenance::Record,
    rebuilt: &[pkg_format::Manifest],
) -> Outcome {
    let mut o = Outcome::default();

    for out in &record.output {
        let coord = coord_of(&out.name, &out.subpkg, &out.version, out.release, &out.arch);
        let rb = rebuilt.iter().find(|m| {
            m.package.name == out.name
                && m.package.subpkg == out.subpkg
                && m.package.version == out.version
                && m.package.release == out.release
                && m.package.arch == out.arch
        });
        let Some(rb) = rb else {
            o.missing.push(coord);
            continue;
        };
        let payload_ok = rb.payload.sha256 == out.payload_sha256;
        match load_published_manifest(root, out) {
            Some(published) => match manifest_content_delta(&published, rb) {
                None if payload_ok => o.matched.push(coord),
                None => o.diverged.push((
                    coord,
                    format!(
                        "payload sha differs from the signed record: want {} got {}",
                        abbrev(&out.payload_sha256),
                        abbrev(&rb.payload.sha256)
                    ),
                )),
                Some(delta) => o.diverged.push((coord, delta)),
            },
            None if payload_ok => o.unverified.push(coord),
            None => o.diverged.push((
                coord,
                format!(
                    "payload sha differs and published pkg-meta absent: want {} got {}",
                    abbrev(&out.payload_sha256),
                    abbrev(&rb.payload.sha256)
                ),
            )),
        }
    }

    for m in rebuilt {
        let p = &m.package;
        let attested = record.output.iter().any(|out| {
            out.name == p.name
                && out.subpkg == p.subpkg
                && out.version == p.version
                && out.release == p.release
                && out.arch == p.arch
        });
        if !attested {
            o.extra
                .push(coord_of(&p.name, &p.subpkg, &p.version, p.release, &p.arch));
        }
    }

    o
}

/// Full-manifest content delta between the published pkg-meta and the rebuilt
/// one, ignoring the signature. The rebuild signs with an ephemeral key, so
/// the signatures always differ; we verify reproducible CONTENT, not the key.
/// Neutralizing both signatures to the same value makes `repro_delta` return
/// `None` iff every signed section (files, deps, meta, license, payload, ...)
/// is byte-identical. `None` == reproduced.
fn manifest_content_delta(
    published: &pkg_format::Manifest,
    rebuilt: &pkg_format::Manifest,
) -> Option<String> {
    let mut a = published.clone();
    let mut b = rebuilt.clone();
    let neutral = pkg_format::Signature {
        algorithm: String::new(),
        public_key: String::new(),
        value: String::new(),
    };
    a.signature = neutral.clone();
    b.signature = neutral;
    autobuilder_core::repro_delta(std::slice::from_ref(&a), std::slice::from_ref(&b))
}

#[allow(clippy::too_many_arguments)]
fn emit_rebuild_report(
    ctx: &Ctx,
    meta_path: &Path,
    record: &pkg_format::provenance::Record,
    record_sha: &str,
    signed_by: &str,
    report: Outcome,
) -> Result<(), Error> {
    let reproduced = report.diverged.is_empty()
        && report.missing.is_empty()
        && report.extra.is_empty()
        && report.unverified.is_empty();

    if ctx.json {
        let v = serde_json::json!({
            "reproduced": reproduced,
            "verdict": "full-manifest",
            "meta": meta_path.display().to_string(),
            "record": record_sha,
            "signed_by": signed_by,
            "outputs_total": record.output.len(),
            "matched": report.matched,
            "diverged": report.diverged.iter()
                .map(|(c, d)| serde_json::json!({"output": c, "delta": d}))
                .collect::<Vec<_>>(),
            "missing": report.missing,
            "extra": report.extra,
            "unverified": report.unverified,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!(
            "rebuild {} {}-{} rel {}  (full-manifest)",
            if reproduced { "REPRODUCED" } else { "DIVERGED" },
            record.recipe.name,
            record.recipe.version,
            record.recipe.release
        );
        println!("  record         {record_sha}");
        println!("  signed_by      {signed_by}");
        println!("  buildroot      {}", record.buildroot.buildroot_repo);
        println!(
            "  outputs        {} matched, {} diverged, {} missing, {} extra, {} unverified (of {})",
            report.matched.len(),
            report.diverged.len(),
            report.missing.len(),
            report.extra.len(),
            report.unverified.len(),
            record.output.len()
        );
        for c in &report.matched {
            println!("    ok         {c}");
        }
        for c in &report.missing {
            println!("    MISSING    {c}: recipe did not re-emit this subpackage");
        }
        for c in &report.extra {
            println!("    EXTRA      {c}: rebuilt but not in the attested [[output]]");
        }
        for c in &report.unverified {
            println!("    UNVERIFIED {c}: payload matched but published pkg-meta absent");
        }
        for (c, delta) in &report.diverged {
            // repro_delta labels its two sides "first"/"second" (and -/+),
            // written for the worker's two-pass gate; here first/- is the
            // attested artifact and second/+ is this rebuild.
            println!("    DIVERGED   {c}  [ - = attested,  + = rebuilt ]");
            for line in delta.lines() {
                println!("      {line}");
            }
        }
    }

    if reproduced {
        Ok(())
    } else {
        Err(prov(format!(
            "rebuild DIVERGED: {} diverged, {} missing, {} extra, {} unverified of {} output(s)",
            report.diverged.len(),
            report.missing.len(),
            report.extra.len(),
            report.unverified.len(),
            record.output.len()
        )))
    }
}

/// Load one published output pkg-meta from the repo. `None` if absent -- the
/// caller downgrades that output to payload-only (`unverified`).
fn load_published_manifest(
    root: &Path,
    out: &pkg_format::provenance::OutputRef,
) -> Option<pkg_format::Manifest> {
    let mp = repo_layout::pkgs_path(root, &out.name, &out.subpkg, &out.version, out.release as u64, &out.arch);
    let bytes = read(&mp).ok()?;
    pkg_format::parse(&bytes).ok()
}

/// Materialize a build sysroot from a record's pinned inputs, content-
/// addressed. Unlike `pkg_sysroot::assemble` (name-resolution: "the newest
/// matching manifest"), every package is pinned to an exact payload sha and
/// pkg-meta sha, so a repo holding several releases of the same name yields
/// the exact bytes the attested build saw. Payload integrity comes from
/// pkg-payload's verifying reader (per-file sha vs the manifest) plus the
/// pinned pkg-meta sha check.
///
/// The pass structure mirrors the dispatcher worker's sysroot assembly so
/// the build sees the identical tree: `floor` inputs first (the lib-only
/// floor's `filesystem` lays down `/usr/lib64` as a symlink into `lib`),
/// then [`desymlink_lib64`] reopens that symlink as a real directory so the
/// overlay inputs can extract `/usr/lib64/*` (pkg-payload refuses to
/// traverse a symlink component), then [`usrmerge_lib64`] re-collapses it to
/// the canonical single-libdir layout. This whole dance is transitional --
/// it disappears when the lib-only libdir flag-day drops the `/usr/lib64`
/// split -- and is a deliberate mirror of `dispatcher::floor_cache`.
fn materialize_sysroot(
    root: &Path,
    record: &pkg_format::provenance::Record,
    sysroot: &Path,
) -> Result<Vec<pkg_format::Manifest>, Error> {
    let (floor, overlay): (Vec<_>, Vec<_>) =
        record.input.iter().partition(|i| i.origin == "floor");
    verbose::log(2, format!("sysroot: {} floor + {} overlay input(s)", floor.len(), overlay.len()));

    // The parsed input manifests double as the build closure the pipeline's
    // skeleton / license-anchor selection reads (RunConfig.closure_manifests);
    // the worker populates it from the assembled sysroot, so we must too.
    let mut closure: Vec<pkg_format::Manifest> = Vec::with_capacity(record.input.len());
    let mut pending: Vec<(PathBuf, u32)> = Vec::new();
    verbose::log(3, format!("-- floor pass ({} input(s)) --", floor.len()));
    for input in &floor {
        closure.push(extract_input(root, input, sysroot, &mut pending)?);
    }
    desymlink_lib64(sysroot)?;
    verbose::log(3, format!("-- overlay pass ({} input(s)) --", overlay.len()));
    for input in &overlay {
        closure.push(extract_input(root, input, sysroot, &mut pending)?);
    }
    usrmerge_lib64(sysroot)?;

    // usrmerge moved any `/usr/lib64/*` dir the overlay pass created into
    // `/usr/lib`; rebase the deferred chmod targets the same way before
    // applying them, matching the worker's post-usrmerge remap.
    let lib64 = sysroot.join("usr/lib64");
    let lib = sysroot.join("usr/lib");
    let remapped: Vec<(PathBuf, u32)> = pending
        .into_iter()
        .map(|(p, m)| match p.strip_prefix(&lib64) {
            Ok(rest) => (lib.join(rest), m),
            Err(_) => (p, m),
        })
        .collect();
    pkg_payload::apply_pending_dir_chmods(&remapped)
        .map_err(|e| prov(format!("sysroot dir-chmod pass: {e}")))?;
    Ok(closure)
}

/// Assemble the license-reference corpus from a schema-2 record's
/// `[[license_ref]]`: fetch each pinned text from the repo's `license-refs/`
/// store (sha-verified) and write it to `<spdx>.txt` in a scratch corpus
/// dir, which the rebuild passes as `license_reference_dir`. This is what
/// makes the `[license]` section reproduce offline without an out-of-band
/// corpus. Returns `None` when the record pins no texts (schema-1, or an
/// all-bundled build), so the caller can fall back to `--license-corpus`.
fn assemble_license_corpus(
    root: &Path,
    record: &pkg_format::provenance::Record,
    work: &Path,
) -> Result<Option<PathBuf>, Error> {
    if record.license_ref.is_empty() {
        return Ok(None);
    }
    let dir = work.join("license-corpus");
    std::fs::create_dir_all(&dir).map_err(|source| Error::Io {
        path: dir.clone(),
        source,
    })?;
    for lr in &record.license_ref {
        let blob_path = repo_layout::license_ref_path(root, &lr.sha256)
            .map_err(|e| prov(format!("license_ref path for {}: {e}", lr.spdx)))?;
        let bytes = read(&blob_path)?;
        let got = sha256_hex(&bytes);
        if got != lr.sha256 {
            return Err(prov(format!(
                "license-ref {} corrupt: want {} got {}",
                lr.spdx,
                abbrev(&lr.sha256),
                abbrev(&got)
            )));
        }
        let dest = dir.join(format!("{}.txt", lr.spdx));
        if dest.parent() != Some(dir.as_path()) {
            return Err(prov(format!("license_ref.spdx {:?} is not a file name", lr.spdx)));
        }
        std::fs::write(&dest, &bytes).map_err(|source| Error::Io {
            path: dest,
            source,
        })?;
    }
    eprintln!(
        "rebuild: assembled {} license-ref(s) from the record: {}",
        record.license_ref.len(),
        record.license_ref.iter().map(|r| r.spdx.as_str()).collect::<Vec<_>>().join(", ")
    );
    Ok(Some(dir))
}

/// Extract one pinned input into `sysroot`, sha-checking its pkg-meta and
/// payload against the record before pkg-payload's verifying reader runs.
/// Returns the parsed pkg-meta so the caller can assemble the build closure.
fn extract_input(
    root: &Path,
    input: &pkg_format::provenance::InputRef,
    sysroot: &Path,
    pending: &mut Vec<(PathBuf, u32)>,
) -> Result<pkg_format::Manifest, Error> {
    verbose::log(
        3,
        format!(
            "sysroot += {}:{}/{} {}-{}.{} ({}, payload {})",
            input.repo,
            input.name,
            input.subpkg,
            input.version,
            input.release,
            input.arch,
            input.origin,
            abbrev(&input.payload_sha256),
        ),
    );
    let input_root = repo_root_for(root, &input.repo);

    // Pinned source pkg-meta (sha-checked), which drives extraction.
    let mp = repo_layout::pkgs_path(
        &input_root,
        &input.name,
        &input.subpkg,
        &input.version,
        input.release as u64,
        &input.arch,
    );
    let mbytes = read(&mp)?;
    if sha256_hex(&mbytes) != input.manifest_sha256 {
        return Err(prov(format!(
            "{}:{}/{} pkg-meta sha mismatch: want {} got {}",
            input.repo,
            input.name,
            input.subpkg,
            abbrev(&input.manifest_sha256),
            abbrev(&sha256_hex(&mbytes))
        )));
    }
    let imani = pkg_format::parse(&mbytes)
        .map_err(|e| prov(format!("{}:{}/{} parse pkg-meta: {e}", input.repo, input.name, input.subpkg)))?;
    if imani.payload.sha256 != input.payload_sha256 {
        return Err(prov(format!(
            "{}:{}/{} pkg-meta names payload {} but record pins {}",
            input.repo,
            input.name,
            input.subpkg,
            abbrev(&imani.payload.sha256),
            abbrev(&input.payload_sha256)
        )));
    }

    // Content-addressed payload blob. Streamed from a File (not loaded whole),
    // so fetch-on-demand it explicitly first -- the read helpers cover the
    // in-memory reads but this open bypasses them.
    let dp = repo_layout::data_path(&input_root, &input.payload_sha256)
        .map_err(|e| prov(format!("{}:{}/{} payload path: {e}", input.repo, input.name, input.subpkg)))?;
    ensure_fetched(&dp)?;
    let f = std::fs::File::open(&dp).map_err(|source| Error::Io {
        path: dp.clone(),
        source,
    })?;
    let pend = pkg_payload::open(f, &imani)
        .extract_to_deferred_dir_chmod(
            sysroot,
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::KeepDir,
        )
        .map_err(|e| prov(format!("{}:{}/{} extract into sysroot: {e}", input.repo, input.name, input.subpkg)))?;
    pending.extend(pend);
    Ok(imani)
}

/// Reopen a lib-only floor's `/usr/lib64` symlink as an empty real directory
/// so overlay inputs can extract `/usr/lib64/*` without pkg-payload refusing
/// to traverse the symlink. No-op when absent or already a real dir. A mirror
/// of `dispatcher::floor_cache::desymlink_lib64`; transitional (removed at the
/// lib-only libdir flag-day).
fn desymlink_lib64(sysroot: &Path) -> Result<(), Error> {
    let lib64 = sysroot.join("usr/lib64");
    match std::fs::symlink_metadata(&lib64) {
        Ok(m) if m.file_type().is_symlink() => {
            std::fs::remove_file(&lib64)
                .map_err(|e| prov(format!("desymlink rm {}: {e}", lib64.display())))?;
            std::fs::create_dir(&lib64)
                .map_err(|e| prov(format!("desymlink mkdir {}: {e}", lib64.display())))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Collapse a real `/usr/lib64` directory back into `/usr/lib` + a `lib`
/// symlink, so the build sees the canonical single-libdir layout. No-op when
/// `/usr/lib64` is already a symlink or absent. A mirror of
/// `dispatcher::floor_cache::usrmerge_lib64`; transitional.
fn usrmerge_lib64(sysroot: &Path) -> Result<(), Error> {
    let usr = sysroot.join("usr");
    let lib = usr.join("lib");
    let lib64 = usr.join("lib64");
    let md = match std::fs::symlink_metadata(&lib64) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(&lib).map_err(|e| prov(format!("usrmerge mkdir {}: {e}", lib.display())))?;
    merge_dir(&lib64, &lib)?;
    std::fs::remove_dir_all(&lib64).map_err(|e| prov(format!("usrmerge rm {}: {e}", lib64.display())))?;
    std::os::unix::fs::symlink("lib", &lib64)
        .map_err(|e| prov(format!("usrmerge symlink {}: {e}", lib64.display())))
}

/// Recursively move every entry of `src` (lib64) into `dst` (lib), merging
/// shared directories. On a file/file collision the `dst` (overlay) copy
/// wins and the `src` duplicate is dropped; a dir/non-dir disagreement is a
/// hard error. Mirror of `dispatcher::floor_cache::merge_dir`.
fn merge_dir(src: &Path, dst: &Path) -> Result<(), Error> {
    let entries =
        std::fs::read_dir(src).map_err(|e| prov(format!("usrmerge read {}: {e}", src.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| prov(format!("usrmerge entry: {e}")))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let from_is_dir = entry
            .file_type()
            .map_err(|e| prov(format!("usrmerge stat {}: {e}", from.display())))?
            .is_dir();
        match std::fs::symlink_metadata(&to) {
            Err(_) => std::fs::rename(&from, &to)
                .map_err(|e| prov(format!("usrmerge mv {} -> {}: {e}", from.display(), to.display())))?,
            Ok(dm) if from_is_dir && dm.is_dir() => merge_dir(&from, &to)?,
            Ok(dm) if !from_is_dir && !dm.is_dir() => {
                std::fs::remove_file(&from)
                    .map_err(|e| prov(format!("usrmerge drop lib64 dup {}: {e}", from.display())))?;
            }
            Ok(_) => {
                return Err(prov(format!(
                    "usrmerge dir/non-dir mismatch at {}: lib and lib64 disagree on type",
                    to.display()
                )));
            }
        }
    }
    Ok(())
}

/// Resolve the on-disk root for an input's repo.
///
/// A provenance record names its inputs by repo NAME, and a name is not a
/// path: repos sit at `<base>/<name>` when they belong to no stream and at
/// `<base>/<stream>/<name>` when they do, where the directory leaf is the
/// bare name and the repo's own name carries the stream. Assuming the leaf
/// equals the name -- `root.parent().join(repo_name)` -- resolves
/// `Sandcastle-Base` to `<base>/Sandcastle/Sandcastle-Base`, which does not
/// exist, and every input from that repo is then reported missing when it is
/// sitting right there.
///
/// So the name is matched against what each candidate repo attests about
/// itself in `metadata/provisional_pins.json`, which is signed into
/// `targets.json`. The directory leaf is only a fallback for a repo old
/// enough not to state a name.
fn repo_root_for(root: &Path, repo_name: &str) -> PathBuf {
    if repo_identity(root).as_deref() == Some(repo_name)
        || root.file_name().and_then(|n| n.to_str()) == Some(repo_name)
    {
        return root.to_path_buf();
    }
    // Siblings of `root`, then siblings of its parent -- covering a flat
    // layout, a grouped one, and an input from a repo in neither.
    let levels = [root.parent(), root.parent().and_then(Path::parent)];
    for base in levels.into_iter().flatten() {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if repo_identity(&path).as_deref() == Some(repo_name)
                || path.file_name().and_then(|n| n.to_str()) == Some(repo_name)
            {
                return path;
            }
        }
    }
    // Nothing matched: name the conventional location so the error that
    // follows points somewhere an operator can act on.
    match root.parent() {
        Some(parent) => parent.join(repo_name),
        None => root.join(repo_name),
    }
}

/// The name a repo states for itself in its pins pointer, if it states one.
fn repo_identity(repo_root: &Path) -> Option<String> {
    let bytes = std::fs::read(repo_root.join("metadata/provisional_pins.json")).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    doc.get("name")?.as_str().map(str::to_string)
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

// ---- fetch-on-demand -------------------------------------------------------
//
// Provenance reads a `/data/repo`-shaped tree: the target pkg-meta, its stub,
// the signed record, and every pinned input's pkg-meta + payload blob in its
// (possibly internal `Buildroot-*`) repo. A thin client has none of that
// locally. A `Fetcher` mirrors the server tree on demand: any path under
// `tree_root` maps to `<base_url>/<path relative to tree_root>` and is fetched
// over plain HTTP into the local cache on a read miss. Plain HTTP is sound here
// because trust never comes from the transport: the target pkg-meta must be the
// installed build (or signed by a trusted key), the record must be signed by the
// same key, and every other byte is hash-checked against the record. The
// fetcher is a per-command thread-local so the many free-function read sites
// need no signature churn.

struct Fetcher {
    tree_root: PathBuf,
    base_url: String,
    /// Repo NAME -> that repo's base URL, from the configured drop-ins.
    ///
    /// A record names its inputs by repo name (`Sandcastle-Base`), which is
    /// not the same string as the URL's last path segment (`.../Sandcastle/
    /// Base`). Appending the name to the target's base URL therefore builds
    /// `.../Sandcastle/Sandcastle-Base/...` and 404s on every input a record
    /// pins -- which is what made whole-archive verification look impossible
    /// when it was one string away. The map resolves the name the record
    /// actually uses.
    ///
    /// Fetching these over plain HTTP is safe without TUF: every byte is
    /// checked against a hash in the record, and the record itself is
    /// signature-verified and output-bound before any input is read.
    repo_urls: BTreeMap<String, String>,
}

/// Why a fetch did not land a file. `NotFound` (a 404) means the repo simply
/// does not carry it -- a probe moves to the next repo. `Other` is a real
/// failure (network down, or an unwritable cache dir when running non-root)
/// that must surface, never be reported as "not found".
enum FetchError {
    NotFound,
    Other(String),
}

impl Fetcher {
    fn url_for(&self, path: &Path) -> Result<String, FetchError> {
        let rel = path.strip_prefix(&self.tree_root).map_err(|_| {
            FetchError::Other(format!("path {} is outside the provenance cache root", path.display()))
        })?;
        if !only_normal_components(rel) {
            return Err(FetchError::Other(format!(
                "path {} climbs out of the provenance cache root",
                path.display()
            )));
        }
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        // `<cache>/<repo-name>/<rest...>`: a configured repo of that name
        // knows its own URL, whatever path segment it is served under. Only
        // when the name is unknown does this fall back to appending it to the
        // target's base, which is right for a repo served as a sibling under
        // the same base and wrong for one that is not -- see `repo_urls`.
        if let Some((repo, rest)) = parts.split_first() {
            if let Some(base) = self.repo_urls.get(repo) {
                return Ok(format!("{}/{}", base.trim_end_matches('/'), rest.join("/")));
            }
        }
        Ok(format!("{}/{}", self.base_url.trim_end_matches('/'), parts.join("/")))
    }

    fn fetch(&self, path: &Path) -> Result<(), FetchError> {
        let url = self.url_for(path)?;
        crate::common::verbose::log(3, format!("GET {url}"));
        let bytes = match ureq::get(&url).call() {
            Ok(resp) => {
                // A rebuild pulls source tarballs and payloads, which are the
                // large fetches in this command; Content-Length is what turns
                // the line into a percentage rather than a rising number.
                let size = resp
                    .header("Content-Length")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let label = url.rsplit('/').next().unwrap_or("").to_string();
                let mut buf = Vec::new();
                crate::common::progress::named_reader(label, size, resp.into_reader())
                    .read_to_end(&mut buf)
                    .map_err(|e| FetchError::Other(format!("read body {url}: {e}")))?;
                buf
            }
            Err(ureq::Error::Status(404, _)) => return Err(FetchError::NotFound),
            Err(e) => return Err(FetchError::Other(format!("GET {url}: {e}"))),
        };
        // A content-addressed store file (data/, provenance/, sources/,
        // recipes/) is named by its sha256; verify the fetched bytes hash to it
        // so a truncated or corrupt transfer fails HERE with a clear message
        // instead of a downstream "incomplete frame" at zstd time -- and never
        // gets cached as a poisoned blob.
        if let Some(expected) = sha_named(path) {
            let got = sha256_hex(&bytes);
            if got != expected {
                return Err(FetchError::Other(format!(
                    "{url}: fetched {} bytes hashing to {} but the store names it {} \
                     (truncated or corrupt transfer)",
                    bytes.len(),
                    abbrev(&got),
                    abbrev(&expected)
                )));
            }
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                FetchError::Other(format!("cache dir {}: {e}", parent.display()))
            })?;
        }
        // Atomic: write a sibling temp then rename, so an interrupted fetch
        // never leaves a partial file a later run would trust.
        let tmp = path.with_extension("fetch-tmp");
        std::fs::write(&tmp, &bytes)
            .map_err(|e| FetchError::Other(format!("cache write {}: {e}", tmp.display())))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| FetchError::Other(format!("cache commit {}: {e}", path.display())))
    }
}

/// The sha256 a store path is content-addressed by, if its filename is a bare
/// 64-hex digest (data/provenance/sources/recipes blobs). `None` for
/// name-addressed files (pkg-meta, provenance.toml).
fn sha_named(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    (name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())).then(|| name.to_string())
}

/// pkg's disk-backed per-user cache, never `/tmp`: a rebuild sysroot would
/// fill a tmpfs.
pub(super) fn pkg_cache_base() -> PathBuf {
    crate::common::cache::base()
}

/// Where on-demand provenance fetches are cached.
fn provenance_cache_dir() -> PathBuf {
    pkg_cache_base().join("provenance")
}

/// Default rebuild scratch (sysroot + build tree + source cache) for record
/// `record_sha`. Disk-backed under [`pkg_cache_base`], never `/tmp`; overridden
/// by `--work`.
fn default_work_dir(record_sha: &str) -> PathBuf {
    pkg_cache_base().join("rebuild").join(&record_sha[..16.min(record_sha.len())])
}

thread_local! {
    static FETCHER: std::cell::RefCell<Option<Fetcher>> = const { std::cell::RefCell::new(None) };
}

/// Install a fetcher for the current command; the returned guard clears it on
/// drop so the thread-local never leaks past one invocation.
struct FetcherGuard;

fn set_fetcher(f: Fetcher) -> FetcherGuard {
    FETCHER.with(|slot| *slot.borrow_mut() = Some(f));
    FetcherGuard
}

impl Drop for FetcherGuard {
    fn drop(&mut self) {
        FETCHER.with(|slot| *slot.borrow_mut() = None);
    }
}

/// If a fetcher is installed and `path` is an absent file UNDER the cache tree,
/// fetch it. Paths outside the tree (scratch sysroot, work dir) are left to the
/// natural filesystem read, so rebuild's non-repo reads are unaffected. A
/// content-addressed cache entry that no longer hashes to its name (a
/// truncated blob left by an older client) is dropped and re-fetched, so a
/// poisoned cache self-heals rather than failing every run.
fn ensure_fetched(path: &Path) -> Result<(), Error> {
    ensure_fetched_bytes(path).map(|_| ())
}

/// The body of [`ensure_fetched`], handing back the bytes when the integrity
/// check had to read them anyway.
///
/// A content-addressed cache entry is re-hashed on every read, which means
/// reading it; the caller then read it a second time. That doubles the I/O of
/// every verify, and on a package whose pinned inputs run to gigabytes --
/// anything floored on clang or llvm -- it is the difference between seconds
/// and minutes. Returning the bytes costs an allocation the caller was about
/// to make regardless.
///
/// `None` means "not read here, read it yourself": no fetcher, a path outside
/// the cache tree, a name that is not a content address (a pkg-meta), or a
/// blob that was just fetched.
fn only_normal_components(rel: &Path) -> bool {
    rel.components().all(|c| matches!(c, std::path::Component::Normal(_)))
}

fn ensure_fetched_bytes(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    FETCHER.with(|slot| {
        let borrow = slot.borrow();
        let Some(f) = borrow.as_ref().filter(|f| path.starts_with(&f.tree_root)) else {
            return Ok(None);
        };
        if !path.strip_prefix(&f.tree_root).is_ok_and(only_normal_components) {
            return Err(prov(format!(
                "path {} climbs out of the provenance cache root",
                path.display()
            )));
        }
        if path.exists() {
            match sha_named(path) {
                Some(expected) => match std::fs::read(path) {
                    Ok(bytes) if sha256_hex(&bytes) == expected => return Ok(Some(bytes)),
                    // Unreadable or no longer hashing to its own name: a
                    // truncated blob from an older client. Drop it and refetch
                    // rather than failing every run from here on.
                    _ => {
                        let _ = std::fs::remove_file(path);
                    }
                },
                None => return Ok(None),
            }
        }
        f.fetch(path).map_err(|e| match e {
            FetchError::NotFound => Error::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "not on repo server"),
            },
            FetchError::Other(m) => prov(m),
        })?;
        Ok(None)
    })
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    if let Some(bytes) = ensure_fetched_bytes(path)? {
        return Ok(bytes);
    }
    std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_to_string(path: &Path) -> Result<String, Error> {
    // Through `read` so a re-hashed blob is not read a third time. The
    // invalid-UTF-8 error keeps the shape `fs::read_to_string` gave it.
    let bytes = read(path)?;
    String::from_utf8(bytes).map_err(|_| Error::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ),
    })
}

/// Fetching manifest read: like [`read_manifest`](crate::common::repo::read_manifest) but pulls the pkg-meta
/// from the repo server first when a fetcher is installed and the file is
/// absent.
fn read_manifest(path: &Path) -> Result<pkg_format::Manifest, Error> {
    let bytes = read(path)?;
    pkg_format::parse(&bytes).map_err(|e| Error::Manifest {
        path: path.to_path_buf(),
        source: Box::new(e),
    })
}

#[cfg(test)]
mod tests {

    fn hdr(schema: u32, builder: &str, version: &str, policy: &str) -> pkg_format::provenance::Header {
        pkg_format::provenance::Header {
            kind: pkg_format::provenance::KIND.into(),
            schema,
            build_id: "b".into(),
            registry: "base".into(),
            registry_sha: "0".into(),
            buildroot_repo: "Buildroot-1.5".into(),
            source_date_epoch: 0,
            published: 0,
            env_fingerprint: "sha256:0".into(),
            winning_probe: "make".into(),
            builder: builder.into(),
            builder_version: version.into(),
            probe_policy_sha256: policy.into(),
        }
    }

    fn write_policy(root: &std::path::Path, bytes: &[u8]) -> String {
        let sha = recipe_bundle::sha256_hex(bytes);
        let path = repo_layout::policies_path(root, &sha).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        sha
    }

    /// `ProbePolicy` has no `Debug`, so `unwrap_err` is unavailable -- match
    /// instead of adding a derive to another crate's type for a test's sake.
    fn err_of<E: std::fmt::Display>(
        r: Result<autobuilder_core::ProbePolicy, E>,
    ) -> String {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    const TINY_POLICY: &str = "schema_version = 1\norder = []\n[tuning]\njobs = 9\n";

    #[test]
    fn load_pinned_policy_returns_the_stored_contract() {
        let td = tempfile::tempdir().unwrap();
        let sha = write_policy(td.path(), TINY_POLICY.as_bytes());
        let policy = super::load_pinned_policy(td.path(), &sha).expect("loads");
        assert_eq!(policy.fingerprint(), sha);
        assert_eq!(policy.source_text(), TINY_POLICY);
    }

    /// The store is self-verifying. A blob whose bytes drifted from the sha the
    /// record pinned must not be used -- replaying under an unknown flag
    /// contract is the failure this whole path exists to prevent.
    #[test]
    fn load_pinned_policy_rejects_a_content_address_mismatch() {
        let td = tempfile::tempdir().unwrap();
        let sha = write_policy(td.path(), TINY_POLICY.as_bytes());
        let path = repo_layout::policies_path(td.path(), &sha).unwrap();
        std::fs::write(&path, "schema_version = 1\norder = []\n[tuning]\njobs = 1\n").unwrap();
        let err = err_of(super::load_pinned_policy(td.path(), &sha));
        assert!(err.contains("hashes to"), "{err}");
        assert!(err.contains(&sha), "names the pinned sha: {err}");
    }

    /// The most likely failure of the whole path: the record travels with the
    /// package, the policy blob only exists in the repo that built it. The
    /// message has to say what is missing and why it is fatal, or the reader
    /// gets a bare ENOENT on a sharded path they cannot interpret.
    #[test]
    fn load_pinned_policy_explains_an_absent_blob() {
        let td = tempfile::tempdir().unwrap();
        let sha = "ab".repeat(32);
        let err = err_of(super::load_pinned_policy(td.path(), &sha));
        assert!(err.contains(&sha), "names the pinned sha: {err}");
        assert!(err.contains("flag contract"), "says what it is: {err}");
        assert!(err.contains("policies/ab/ab/"), "says where to get it: {err}");
        assert!(
            err.contains("refuses rather than falling back"),
            "says why it is fatal: {err}"
        );
    }

    #[test]
    fn load_pinned_policy_rejects_an_unparseable_blob() {
        let td = tempfile::tempdir().unwrap();
        let sha = write_policy(td.path(), b"this is not a probes.toml");
        let err = err_of(super::load_pinned_policy(td.path(), &sha));
        assert!(err.contains("does not parse"), "{err}");
    }

    #[test]
    fn load_pinned_policy_rejects_non_utf8() {
        let td = tempfile::tempdir().unwrap();
        let sha = write_policy(td.path(), &[0xff, 0xfe, 0x00]);
        let err = err_of(super::load_pinned_policy(td.path(), &sha));
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    /// An empty pin on a schema-6 record is legacy: it meant "the compiled-in
    /// default at the recorded builder_version", which replay cannot verify,
    /// because that default is not fixed across versions. Warn and continue --
    /// those records are still worth rebuilding.
    #[test]
    fn restore_warns_but_succeeds_for_a_schema_6_unpinned_build() {
        let td = tempfile::tempdir().unwrap();
        super::restore_probe_policy(td.path(), &hdr(6, "ur", "v0.3.1", ""))
            .expect("an unpinned schema-6 policy is not fatal");
    }

    /// Schema 7 pins the builtin, so the common replay names a policy this
    /// binary already has. It must resolve with no `policies/` blob anywhere --
    /// otherwise pinning the builtin would make every offline replay depend on
    /// fetching a blob it would only compare against itself.
    #[test]
    fn restore_needs_no_blob_when_the_pin_is_our_own_builtin() {
        let td = tempfile::tempdir().unwrap();
        let builtin = autobuilder_core::ProbePolicy::builtin().fingerprint();
        super::restore_probe_policy(td.path(), &hdr(7, "ur", "v0.3.1", builtin))
            .expect("our own builtin needs no store read");
        assert!(
            !td.path().join("policies").exists(),
            "the fast path must not touch the store"
        );
    }

    /// The safety half of that fast path, and the reason pinning the builtin is
    /// worth doing at all: a verifier whose builtin has drifted from the
    /// builder's does NOT match the pinned sha, so it falls through to the
    /// store and refuses rather than silently compiling under its own default.
    /// Schema 6 had no way to notice this.
    #[test]
    fn a_drifted_builtin_does_not_satisfy_the_pin() {
        let td = tempfile::tempdir().unwrap();
        let builtin = autobuilder_core::ProbePolicy::builtin().fingerprint();
        let other = "ab".repeat(32);
        assert_ne!(other, builtin, "fixture must differ from our builtin");
        let err = super::restore_probe_policy(td.path(), &hdr(7, "ur", "v0.3.1", &other))
            .expect_err("a pin we cannot satisfy is fatal")
            .to_string();
        assert!(err.contains("absent"), "refuses and says why: {err}");
    }

    /// An empty pin on an older record means nothing was recorded. Replay may
    /// diverge, but refusing to rebuild those records helps no one -- warn and
    /// continue.
    #[test]
    fn restore_warns_but_succeeds_for_a_pre_schema_6_record() {
        let td = tempfile::tempdir().unwrap();
        super::restore_probe_policy(td.path(), &hdr(5, "", "", ""))
            .expect("an unrecorded policy is not fatal");
    }

    /// A pinned policy whose blob is gone is fatal. Falling back to the default
    /// would compile with different flags than the record attests, silently.
    #[test]
    fn restore_fails_when_a_pinned_policy_is_missing() {
        let td = tempfile::tempdir().unwrap();
        let h = hdr(6, "ur", "v0.3.1", &"cd".repeat(32));
        assert!(super::restore_probe_policy(td.path(), &h).is_err());
    }

    #[test]
    fn builder_identity_renders_every_partial_state() {
        assert_eq!(
            super::builder_identity(&hdr(6, "ur", "v0.3.1", "")),
            "ur v0.3.1"
        );
        assert_eq!(
            super::builder_identity(&hdr(5, "", "", "")),
            "unknown (record predates schema 6)"
        );
        assert_eq!(
            super::builder_identity(&hdr(6, "ur", "", "")),
            "ur (version unrecorded)"
        );
    }

    /// The distinction the field exists for. Schema 7 always pins, so an empty
    /// field is legacy on every schema that can carry one -- and a schema-6
    /// empty is an unverifiable claim, not the settled answer schema 6 read it
    /// as. Three states, three renderings.
    #[test]
    fn policy_identity_separates_builtin_from_unrecorded() {
        assert_eq!(
            super::policy_identity(&hdr(6, "ur", "v0.3.1", "")),
            "builtin default, unpinned (schema 6, unverifiable)"
        );
        assert_eq!(
            super::policy_identity(&hdr(5, "", "", "")),
            "unrecorded (record predates schema 6)"
        );
        assert_eq!(
            super::policy_identity(&hdr(7, "ur", "v0.3.1", "")),
            "MALFORMED: schema 7 pins every policy",
            "schema 7 cannot produce an empty pin; saying so beats rendering it as an answer"
        );
        let sha = "ab".repeat(32);
        let shown = super::policy_identity(&hdr(6, "ur", "v0.3.1", &sha));
        assert!(shown.contains("policies/"), "names the store: {shown}");
        assert!(shown.starts_with(&sha[..8]), "abbreviates the sha: {shown}");
    }

    fn repo_at(base: &std::path::Path, rel: &str, attests: Option<&str>) -> PathBuf {
        let dir = base.join(rel);
        std::fs::create_dir_all(dir.join("metadata")).unwrap();
        if let Some(name) = attests {
            std::fs::write(
                dir.join("metadata/provisional_pins.json"),
                format!(r#"{{"schema":1,"name":"{name}","pins":{{}}}}"#),
            )
            .unwrap();
        }
        dir
    }

    // The leaf is `Base` but the repo is `Sandcastle-Base`. The old sibling
    // guess produced <base>/Sandcastle/Sandcastle-Base and every input from
    // that repo was reported missing while sitting right there.
    #[test]
    fn repo_root_for_finds_a_grouped_sibling_by_its_attested_name() {
        let d = tempfile::tempdir().unwrap();
        let common = repo_at(d.path(), "Sandcastle/Common", Some("Sandcastle-Common"));
        let base = repo_at(d.path(), "Sandcastle/Base", Some("Sandcastle-Base"));
        assert_eq!(repo_root_for(&common, "Sandcastle-Base"), base);
    }

    // A repo outside the stream (a buildroot at depth 1) is one level further.
    #[test]
    fn repo_root_for_finds_a_repo_one_level_above_the_stream() {
        let d = tempfile::tempdir().unwrap();
        let common = repo_at(d.path(), "Sandcastle/Common", Some("Sandcastle-Common"));
        let br = repo_at(d.path(), "Buildroot-4.5", None);
        assert_eq!(repo_root_for(&common, "Buildroot-4.5"), br);
    }

    // A flat layout still resolves by leaf, with no pins file needed.
    #[test]
    fn repo_root_for_still_resolves_a_flat_sibling_by_leaf() {
        let d = tempfile::tempdir().unwrap();
        let common = repo_at(d.path(), "Common", None);
        let base = repo_at(d.path(), "Base", None);
        assert_eq!(repo_root_for(&common, "Base"), base);
    }

    // An input tagged with the target's own repo resolves to the target.
    #[test]
    fn repo_root_for_resolves_the_targets_own_repo_to_itself() {
        let d = tempfile::tempdir().unwrap();
        let common = repo_at(d.path(), "Sandcastle/Common", Some("Sandcastle-Common"));
        assert_eq!(repo_root_for(&common, "Sandcastle-Common"), common);
    }

    // Nothing matches: name the conventional sibling so the error points
    // somewhere actionable rather than at an empty string.
    #[test]
    fn repo_root_for_falls_back_to_the_conventional_sibling() {
        let d = tempfile::tempdir().unwrap();
        let common = repo_at(d.path(), "Sandcastle/Common", Some("Sandcastle-Common"));
        assert_eq!(
            repo_root_for(&common, "Nope"),
            d.path().join("Sandcastle").join("Nope")
        );
    }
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
    /// The one key fixtures sign pkg-metas and records with, as a repo does.
    fn test_key() -> (pkg_sign::PublicKey, pkg_sign::PrivateKey) {
        let sk = pkg_sign::PrivateKey::from_bytes([7u8; 32]);
        (sk.public_key(), sk)
    }

    fn test_trust() -> Vec<String> {
        vec![pkg_sign::encode_pubkey(&test_key().0)]
    }

    fn signed(mut m: Manifest) -> Manifest {
        let (pk, sk) = test_key();
        m.signature.public_key = pkg_sign::encode_pubkey(&pk);
        m.signature.value = pkg_sign::sign(&sk, &m).to_hex();
        m
    }

    fn write_pkgmeta(
        root: &Path,
        name: &str,
        subpkg: &str,
        ver: &str,
        rel: u32,
        arch: &str,
        payload: &str,
    ) -> (PathBuf, String) {
        let bytes = pkg_format::canonical_bytes(&signed(mani(name, subpkg, ver, rel, arch, payload)));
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
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: crate::common::confirm::Level::default(),
            license: crate::common::config::LicenseConfig::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }

    /// Repo + input payload + output pkg-meta + an unsigned `Record`
    /// binding them. Shared so a test can sign it and then decide what to
    /// do to the stored blob.
    fn record_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, Record) {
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

        let record = Record {
            buildroot: Header {
                kind: KIND.into(),
                schema: SCHEMA,
                build_id: "job-x".into(),
                registry: "base".into(),
                registry_sha: "0".into(),
                buildroot_repo: "Buildroot-1.5".into(),
                source_date_epoch: 0,
                published: 0,
                env_fingerprint: "sha256:0".into(),
                winning_probe: "make".into(),
                builder: "ur".into(),
                builder_version: "v0-test".into(),
                probe_policy_sha256: String::new(),
            },
            recipe: RecipeSection {
                name: "acl".into(),
                version: "2.3.2".into(),
                release: 7,
                source_sha256: "0".repeat(64),
                recipe_bundle_sha256: None,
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
            sources: Vec::new(),
            license_ref: Vec::new(),
            signature: None,
        };
        (tmp, root, out_meta, dp, record)
    }

    #[test]
    fn verifies_signed_record_then_flags_a_tampered_input() {
        let (_tmp, root, out_meta, dp, mut record) = record_fixture();
        let (pk, sk) = test_key();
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
        verify(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust() })
            .unwrap_or_else(|e| panic!("clean record should verify: {e}"));

        // Tamper the input payload -> reproduction-incomplete.
        std::fs::write(&dp, b"tampered").unwrap();
        let err = verify(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust() }).unwrap_err();
        assert!(
            matches!(&err, Error::Provenance(m) if m.contains("INCOMPLETE") && m.contains("corrupt")),
            "{err:?}"
        );
    }

    /// A signed record with unknown keys welded in still verifies against
    /// its own signature, because the parse drops them before
    /// `canonical_bytes` is computed. The blob sha binds stub -> blob, so
    /// the attack needs both -- which is exactly what an attacker with
    /// write access to the provenance store has. Re-hashing the tampered
    /// blob into a matching stub is what makes this a real path and not a
    /// checksum failure.
    /// The replayer schema bound `buildroot-attestation.md` requires. A record
    /// from a newer schema must be refused by number, not read partially: a
    /// bump can change what fields this build already models are taken to
    /// mean, so any verdict -- a divergence report especially -- would be
    /// about this client being stale rather than about the package.
    #[test]
    fn a_record_from_a_newer_schema_is_refused_by_number() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        record.buildroot.schema = pkg_format::provenance::SCHEMA + 1;
        let (pk, sk) = test_key();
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
        let err = verify(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust() })
            .expect_err("a newer schema must be refused");
        let msg = format!("{err:?}");
        // Both numbers, so the reader knows which side is behind.
        assert!(
            msg.contains(&format!("schema {}", pkg_format::provenance::SCHEMA + 1)),
            "names the record's schema: {msg}"
        );
        assert!(
            msg.contains(&format!("at most schema {}", pkg_format::provenance::SCHEMA)),
            "names what this build understands: {msg}"
        );
        // And not as a tampering error, which is what the round-trip check
        // would have called it.
        assert!(!msg.contains("does not round-trip"), "wrong diagnosis: {msg}");
    }

    /// The bound is an upper bound only: the current schema still verifies.
    #[test]
    fn a_record_at_the_current_schema_still_verifies() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        assert_eq!(record.buildroot.schema, pkg_format::provenance::SCHEMA);
        let (pk, sk) = test_key();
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
        let err = verify(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust() });
        if let Err(e) = &err {
            let m = format!("{e:?}");
            assert!(!m.contains("understands at most"), "bound must not fire here: {m}");
        }
    }

    #[test]
    fn a_record_carrying_unmodelled_content_is_refused() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let (pk, sk) = test_key();
        let sig = pkg_sign::sign_bytes(&sk, &record.canonical_bytes());
        record.signature = Some(Signature {
            algorithm: "ed25519".into(),
            public_key: pkg_sign::encode_pubkey(&pk),
            value: sig.to_hex(),
        });

        // The signature is over canonical_bytes, which the injected keys
        // do not affect -- so it stays valid across the tamper.
        let clean = record.signed_bytes();
        let tampered = String::from_utf8(clean.clone())
            .unwrap()
            .replace("[recipe]", "smuggled = \"unsigned payload\"\n\n[recipe]")
            .into_bytes();
        assert_ne!(clean, tampered, "fixture must actually differ");

        let record_sha = sha256_hex(&tampered);
        let bp = repo_layout::provenance_path(&root, &record_sha).unwrap();
        std::fs::create_dir_all(bp.parent().unwrap()).unwrap();
        std::fs::write(&bp, &tampered).unwrap();
        std::fs::write(
            out_meta.with_file_name("provenance.toml"),
            stub_bytes("job-x", &format!("sha256:{record_sha}")),
        )
        .unwrap();

        let ctx = ctx_for(&root);
        let err = verify(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust() })
            .expect_err("a record carrying unsigned content must not verify");
        assert!(
            matches!(&err, Error::Provenance(m) if m.contains("does not round-trip")),
            "{err:?}"
        );
    }

    /// The bug this map exists for. A record names its inputs by repo NAME
    /// (`Sandcastle-Base`), which is not the URL's last segment (`.../
    /// Sandcastle/Base`). Appending the name to the target's base built
    /// `.../Sandcastle/Sandcastle-Base/...` and 404'd on every pinned input --
    /// which read as "the repo does not have it" when the bytes were served
    /// all along, one string away.
    #[test]
    fn a_configured_repo_name_resolves_to_its_own_url() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let mut urls = BTreeMap::new();
        urls.insert("Sandcastle-Base".to_string(), "http://h/Sandcastle/Base".to_string());
        let f = Fetcher {
            tree_root: root.clone(),
            base_url: "http://h/Sandcastle".into(),
            repo_urls: urls,
        };
        let p = root.join("Sandcastle-Base/data/ab/cd/abcd");
        assert_eq!(f.url_for(&p).ok(), Some("http://h/Sandcastle/Base/data/ab/cd/abcd".into()));
    }

    /// An unknown repo name keeps the old behaviour: appended to the target's
    /// base, which is right for a repo served as a sibling under it.
    #[test]
    fn an_unconfigured_repo_name_falls_back_to_the_base_url() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let f = Fetcher {
            tree_root: root.clone(),
            base_url: "http://h/Sandcastle".into(),
            repo_urls: BTreeMap::new(),
        };
        let p = root.join("Base/pkgs/zstd/bin/1.5.7/2/x86_64/pkg-meta");
        assert_eq!(
            f.url_for(&p).ok(),
            Some("http://h/Sandcastle/Base/pkgs/zstd/bin/1.5.7/2/x86_64/pkg-meta".into())
        );
    }

    #[test]
    fn split_repo_url_derives_base_and_name() {
        assert_eq!(
            split_repo_url("http://h:8082/Common"),
            ("http://h:8082".into(), "Common".into())
        );
        assert_eq!(
            split_repo_url("https://repo.example.com/Base/"),
            ("https://repo.example.com".into(), "Base".into())
        );
        // No repo-name segment -> empty name (caller skips it), never a broken
        // split of the scheme's `//`.
        assert_eq!(split_repo_url("http://h:8082").1, "");
    }

    #[test]
    fn read_fetches_a_missing_file_under_the_cache_tree() {
        use tiny_http::{Response, Server};
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("provenance-cache");
        let body = b"served-record-bytes".to_vec();

        let server = Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let served = body.clone();
        let handle = std::thread::spawn(move || {
            if let Ok(req) = server.recv() {
                // Path maps <tree_root>/Common/provenance/ab/cd/abcd ->
                // <base>/Common/provenance/ab/cd/abcd.
                assert_eq!(req.url(), "/Common/provenance/ab/cd/abcd");
                let _ = req.respond(Response::from_data(served.clone()));
            }
        });

        let _guard = set_fetcher(Fetcher {
            tree_root: tree_root.clone(),
            base_url: format!("http://127.0.0.1:{port}"),
            repo_urls: BTreeMap::new(),
        });
        let target = tree_root.join("Common/provenance/ab/cd/abcd");
        assert!(!target.exists());
        let got = read(&target).expect("miss under the tree fetches from the server");
        assert_eq!(got, body);
        // Cached on disk for the next read.
        assert_eq!(std::fs::read(&target).unwrap(), body);
        handle.join().unwrap();
    }

    #[test]
    fn fetch_distinguishes_404_from_a_real_failure() {
        use tiny_http::{Response, Server};
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");

        // A server that 404s everything.
        let server = Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok(req) = server.recv() {
                let _ = req.respond(Response::empty(404));
            }
        });
        let f = Fetcher { tree_root: tree_root.clone(), base_url: format!("http://127.0.0.1:{port}"), repo_urls: BTreeMap::new() };
        // A 404 is NotFound (a probe moves on), never masked as a write success.
        assert!(matches!(
            f.fetch(&tree_root.join("Common/pkgs/x/bin/1/1/x86_64/pkg-meta")),
            Err(FetchError::NotFound)
        ));
        handle.join().unwrap();

        // An unreachable server is a real failure, not NotFound.
        let dead = Fetcher { tree_root: tree_root.clone(), base_url: "http://127.0.0.1:1".into(), repo_urls: BTreeMap::new() };
        assert!(matches!(
            dead.fetch(&tree_root.join("Base/pkgs/x/bin/1/1/x86_64/pkg-meta")),
            Err(FetchError::Other(_))
        ));
    }

    #[test]
    fn sha_named_recognizes_content_addressed_paths() {
        let sha = "ab".repeat(32);
        assert_eq!(
            sha_named(Path::new(&format!("/x/Base/data/ab/cd/{sha}"))).as_deref(),
            Some(sha.as_str())
        );
        assert!(sha_named(Path::new("/x/pkgs/foo/bin/1/1/x86_64/pkg-meta")).is_none());
        assert!(sha_named(Path::new("/x/provenance.toml")).is_none());
    }

    #[test]
    fn fetch_and_read_reject_and_self_heal_a_corrupt_blob() {
        use tiny_http::{Response, Server};
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");
        let body = b"the-correct-payload-bytes".to_vec();
        let sha = sha256_hex(&body);
        let rel = format!("Base/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);

        // A server that first serves WRONG bytes, then the correct ones.
        let server = Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let good = body.clone();
        let handle = std::thread::spawn(move || {
            if let Ok(req) = server.recv() {
                let _ = req.respond(Response::from_data(b"truncated".to_vec()));
            }
            if let Ok(req) = server.recv() {
                let _ = req.respond(Response::from_data(good.clone()));
            }
        });

        let f = Fetcher { tree_root: tree_root.clone(), base_url: format!("http://127.0.0.1:{port}"), repo_urls: BTreeMap::new() };
        let target = tree_root.join(&rel);
        // A body that does not hash to the path's sha is rejected, not cached.
        assert!(matches!(f.fetch(&target), Err(FetchError::Other(m)) if m.contains("corrupt")));
        assert!(!target.exists(), "poisoned blob must not be cached");

        // Now pre-poison the cache with a wrong file; a read self-heals via the
        // second (correct) server response.
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"stale-garbage").unwrap();
        let _guard = set_fetcher(f);
        let got = read(&target).expect("self-heal re-fetches the correct blob");
        assert_eq!(got, body);
        handle.join().unwrap();
    }

    #[test]
    fn cache_dir_is_user_writable_not_state_root() {
        // Never under a (root-owned) state dir; honors HOME.
        let dir = provenance_cache_dir();
        let s = dir.to_string_lossy();
        assert!(
            s.contains(".cache/pkg/provenance") || s.contains("pkg/provenance") || s.contains("pkg-provenance"),
            "{s}"
        );
        assert!(!s.starts_with("/var/lib/pkg"), "{s}");
    }

    #[test]
    fn read_does_not_fetch_paths_outside_the_cache_tree() {
        // A fetcher is set, but a read of an absent path OUTSIDE tree_root (a
        // scratch/work path) must fall through to a normal filesystem error,
        // never an HTTP attempt.
        let tmp = tempfile::tempdir().unwrap();
        let _guard = set_fetcher(Fetcher {
            tree_root: tmp.path().join("cache"),
            base_url: "http://127.0.0.1:1/unused".into(),
            repo_urls: BTreeMap::new(),
        });
        let outside = tmp.path().join("work/scratch/file");
        let err = read(&outside).unwrap_err();
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    /// Sign `record` with `sk` (or leave it unsigned), publish its blob and
    /// point `out_meta`'s stub at it. Returns the record sha.
    fn seal(root: &Path, out_meta: &Path, record: &mut Record, sk: Option<&pkg_sign::PrivateKey>) -> String {
        record.signature = sk.map(|sk| Signature {
            algorithm: "ed25519".into(),
            public_key: pkg_sign::encode_pubkey(&sk.public_key()),
            value: pkg_sign::sign_bytes(sk, &record.canonical_bytes()).to_hex(),
        });
        let blob = record.signed_bytes();
        let sha = sha256_hex(&blob);
        let bp = repo_layout::provenance_path(root, &sha).unwrap();
        std::fs::create_dir_all(bp.parent().unwrap()).unwrap();
        std::fs::write(&bp, &blob).unwrap();
        std::fs::write(out_meta.with_file_name("provenance.toml"), stub_bytes("job-x", &format!("sha256:{sha}")))
            .unwrap();
        sha
    }

    fn refusal(root: &Path, out_meta: &Path, installed: Option<&Manifest>, trusted: &[String]) -> String {
        let trusted: BTreeSet<String> = trusted.iter().cloned().collect();
        match load_verified_record(root, out_meta, &Anchor { installed, trusted: &trusted }) {
            Ok(_) => panic!("anchored on a record that should be refused"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn a_record_from_another_signer_is_refused() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let (_, stranger) = pkg_sign::generate();
        seal(&root, &out_meta, &mut record, Some(&stranger));
        let e = refusal(&root, &out_meta, None, &test_trust());
        assert!(e.contains("refusing a record from another signer"), "{e}");
    }

    #[test]
    fn an_unsigned_or_altered_record_is_refused() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        seal(&root, &out_meta, &mut record, None);
        assert!(refusal(&root, &out_meta, None, &test_trust()).contains("unsigned"));

        let (_, sk) = test_key();
        seal(&root, &out_meta, &mut record, Some(&sk));
        let mut sig = record.signature.clone().unwrap();
        let flipped = if sig.value.starts_with('0') { "1" } else { "0" };
        sig.value.replace_range(0..1, flipped);
        record.signature = Some(sig);
        let blob = record.signed_bytes();
        let sha = sha256_hex(&blob);
        let bp = repo_layout::provenance_path(&root, &sha).unwrap();
        std::fs::create_dir_all(bp.parent().unwrap()).unwrap();
        std::fs::write(&bp, &blob).unwrap();
        std::fs::write(out_meta.with_file_name("provenance.toml"), stub_bytes("job-x", &format!("sha256:{sha}")))
            .unwrap();
        assert!(refusal(&root, &out_meta, None, &test_trust()).contains("INVALID"));
    }

    #[test]
    fn a_stub_pointing_at_the_wrong_record_or_blob_is_refused() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let (_, sk) = test_key();
        record.output[0].name = "other".into();
        let sha = seal(&root, &out_meta, &mut record, Some(&sk));
        assert!(refusal(&root, &out_meta, None, &test_trust()).contains("not bound"));

        let bp = repo_layout::provenance_path(&root, &sha).unwrap();
        std::fs::write(&bp, b"not the record the stub names").unwrap();
        assert!(refusal(&root, &out_meta, None, &test_trust()).contains("mismatch"));
    }

    #[test]
    fn a_pkg_meta_from_an_untrusted_signer_is_refused() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let (_, sk) = test_key();
        seal(&root, &out_meta, &mut record, Some(&sk));
        let e = refusal(&root, &out_meta, None, &[]);
        assert!(e.contains("not a trusted signer"), "{e}");
    }

    #[test]
    fn a_served_pkg_meta_that_is_not_the_installed_build_is_refused() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let (_, sk) = test_key();
        seal(&root, &out_meta, &mut record, Some(&sk));
        let mut installed = read_manifest(&out_meta).unwrap();
        installed.payload.sha256 = "ee".repeat(32);
        let installed = signed(installed);
        let e = refusal(&root, &out_meta, Some(&installed), &[]);
        assert!(e.contains("not the build installed here"), "{e}");
    }

    #[test]
    fn a_record_naming_an_unsafe_path_component_is_refused() {
        type Poison = fn(&mut Record);
        let cases: [(&str, Poison); 6] = [
            ("license_ref.spdx", |r| {
                r.license_ref.push(pkg_format::provenance::LicenseRef { spdx: "../x".into(), sha256: "0".repeat(64) })
            }),
            ("license_ref.spdx", |r| {
                r.license_ref.push(pkg_format::provenance::LicenseRef { spdx: "/abs".into(), sha256: "0".repeat(64) })
            }),
            ("input.repo", |r| r.input[0].repo = "../..".into()),
            ("input.name", |r| r.input[0].name = "a/b".into()),
            ("input.subpkg", |r| r.input[0].subpkg = "lib/..".into()),
            ("input.arch", |r| r.input[0].arch = String::new()),
        ];
        for (field, poison) in cases {
            let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
            poison(&mut record);
            let (pk, sk) = test_key();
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
            let err = match load_verified_record(&root, &out_meta, &Anchor { installed: None, trusted: &test_trust().into_iter().collect() }) {
                Ok(_) => panic!("{field}: an unsafe record verified"),
                Err(e) => e,
            };
            assert!(
                matches!(&err, Error::Provenance(m) if m.contains("unsafe path component") && m.contains(field)),
                "{field}: {err:?}"
            );
        }
    }

    #[test]
    fn a_cache_path_climbing_out_of_the_tree_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");
        let _guard = set_fetcher(Fetcher {
            tree_root: tree_root.clone(),
            base_url: "http://127.0.0.1:1/unused".into(),
            repo_urls: BTreeMap::new(),
        });
        let err = ensure_fetched_bytes(&tree_root.join("../x")).unwrap_err();
        assert!(matches!(&err, Error::Provenance(m) if m.contains("climbs out")), "{err:?}");
        assert!(!tmp.path().join("x").exists());
    }

    /// Build + sign a record binding `out_meta`, pinning one source, write its
    /// provenance blob + stub, and drop the source blob into sources/. Returns
    /// (out_meta path, source sha, source bytes).
    fn publish_record_with_source(root: &Path) -> (PathBuf, String, Vec<u8>) {
        let out_payload = "cc".repeat(32);
        let (out_meta, _) = write_pkgmeta(root, "acl", "lib", "2.3.2", 7, "x86_64", &out_payload);

        let src_bytes = b"upstream-acl-tarball".to_vec();
        let src_sha = sha256_hex(&src_bytes);
        let src_path = repo_layout::sources_path(root, &src_sha).unwrap();
        std::fs::create_dir_all(src_path.parent().unwrap()).unwrap();
        std::fs::write(&src_path, &src_bytes).unwrap();

        let mut record = record_with_outputs(vec![OutputRef {
            name: "acl".into(),
            subpkg: "lib".into(),
            version: "2.3.2".into(),
            release: 7,
            arch: "x86_64".into(),
            payload_sha256: out_payload,
        }]);
        record.sources = vec![pkg_format::provenance::SourceEntry {
            name: "main".into(),
            sha256: src_sha.clone(),
            spdx: "GPL-3.0-only".into(),
            verified_by: String::new(),
            key_fpr: String::new(),
            sig_created: None,
        }];
        let (pk, sk) = test_key();
        let sig = pkg_sign::sign_bytes(&sk, &record.canonical_bytes());
        record.signature = Some(Signature {
            algorithm: "ed25519".into(),
            public_key: pkg_sign::encode_pubkey(&pk),
            value: sig.to_hex(),
        });
        let blob = record.signed_bytes();
        let record_sha = sha256_hex(&blob);
        let bp = repo_layout::provenance_path(root, &record_sha).unwrap();
        std::fs::create_dir_all(bp.parent().unwrap()).unwrap();
        std::fs::write(&bp, &blob).unwrap();
        std::fs::write(
            out_meta.with_file_name("provenance.toml"),
            stub_bytes("job-x", &format!("sha256:{record_sha}")),
        )
        .unwrap();
        (out_meta, src_sha, src_bytes)
    }

    #[test]
    fn source_attestation_lines_render_signed_and_unsigned() {
        let sources = vec![
            pkg_format::provenance::SourceEntry {
                name: "main".into(),
                sha256: "a".repeat(64),
                spdx: "MIT".into(),
                verified_by: "gpg".into(),
                key_fpr: "8A1F9A6C".into(),
                sig_created: Some("2026-01-04T00:00:00+00:00".into()),
            },
            pkg_format::provenance::SourceEntry {
                name: "gmp".into(),
                sha256: "b".repeat(64),
                spdx: "MIT".into(),
                verified_by: String::new(),
                key_fpr: String::new(),
                sig_created: None,
            },
        ];
        let lines = source_attestation_lines(&sources);
        assert!(lines[0].contains("gpg 8A1F9A6C"), "{}", lines[0]);
        assert!(lines[0].contains("created 2026-01-04"), "{}", lines[0]);
        assert!(lines[0].starts_with("main"), "{}", lines[0]);
        assert!(lines[1].contains("unsigned"), "{}", lines[1]);
        assert!(!lines[1].contains("gpg"), "{}", lines[1]);
    }

    #[test]
    fn download_sources_writes_verified_bytes_and_flags_a_tampered_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Base");
        std::fs::create_dir_all(&root).unwrap();
        let (out_meta, src_sha, src_bytes) = publish_record_with_source(&root);

        let ctx = ctx_for(&root);
        let out = tmp.path().join("srcout");
        download_sources(
            &ctx,
            ProvDownloadSourcesArgs {
                target: out_meta.display().to_string(),
                trust_key: test_trust(),
                out: out.clone(),
            },
        )
        .unwrap();
        // Written under the recipe source name, bytes intact.
        assert_eq!(std::fs::read(out.join("main")).unwrap(), src_bytes);

        // Tamper the source blob -> sha-verify fails.
        let sp = repo_layout::sources_path(&root, &src_sha).unwrap();
        std::fs::write(&sp, b"tampered").unwrap();
        let err = download_sources(
            &ctx,
            ProvDownloadSourcesArgs {
                target: out_meta.display().to_string(),
                trust_key: test_trust(),
                out,
            },
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Provenance(m) if m.contains("corrupt")),
            "{err:?}"
        );
    }

    #[test]
    fn download_sources_reports_a_missing_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Base");
        std::fs::create_dir_all(&root).unwrap();
        let (out_meta, src_sha, _) = publish_record_with_source(&root);
        // Remove the published source blob.
        std::fs::remove_file(repo_layout::sources_path(&root, &src_sha).unwrap()).unwrap();

        let err = download_sources(
            &ctx_for(&root),
            ProvDownloadSourcesArgs {
                target: out_meta.display().to_string(),
                trust_key: test_trust(),
                out: tmp.path().join("srcout"),
            },
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Provenance(m) if m.contains("MISSING")),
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

    fn out_arch(subpkg: &str, arch: &str) -> OutputRef {
        OutputRef {
            name: "libtirpc".into(),
            subpkg: subpkg.into(),
            version: "1.3.8".into(),
            release: 2,
            arch: arch.into(),
            payload_sha256: "00".repeat(32),
        }
    }

    /// The bug this helper exists for. `[[output]]` is sorted by subpackage, so
    /// libtirpc's first entry is `data`, which is noarch -- reading the arch off
    /// it replayed the build under `noarch` and re-stamped lib, debug and
    /// staticdev as noarch, reporting 3 MISSING + 3 EXTRA against a build whose
    /// payload bytes all matched.
    #[test]
    fn target_arch_ignores_a_leading_noarch_output() {
        let outputs = vec![
            out_arch("data", "noarch"),
            out_arch("debug", "x86_64"),
            out_arch("debugsrc", "noarch"),
            out_arch("dev", "noarch"),
            out_arch("lib", "x86_64"),
            out_arch("man", "noarch"),
            out_arch("staticdev", "x86_64"),
        ];
        assert_eq!(super::record_target_arch(&outputs), "x86_64");
    }

    /// The shape that happened to work before, and still must: `bin` sorts
    /// first and carries the arch.
    #[test]
    fn target_arch_reads_an_arch_specific_first_output() {
        let outputs = vec![out_arch("bin", "x86_64"), out_arch("man", "noarch")];
        assert_eq!(super::record_target_arch(&outputs), "x86_64");
    }

    /// A genuinely arch-neutral package has no arch to recover. `noarch` is the
    /// honest answer, and `subpackage_arch` never consults it anyway -- nothing
    /// in the tree carries arch magic.
    #[test]
    fn target_arch_of_an_all_noarch_package_is_noarch() {
        let outputs = vec![out_arch("data", "noarch"), out_arch("man", "noarch")];
        assert_eq!(super::record_target_arch(&outputs), "noarch");
    }

    /// A record with no outputs is malformed; the replay host's arch is the
    /// only defensible guess and matches what this did before.
    #[test]
    fn target_arch_falls_back_when_a_record_has_no_outputs() {
        assert_eq!(super::record_target_arch(&[]), "x86_64");
    }

    /// Order independence: the arch is a property of the build, not of where
    /// the arch-bearing output happens to sort.
    #[test]
    fn target_arch_does_not_depend_on_output_order() {
        let a = vec![out_arch("data", "noarch"), out_arch("lib", "x86_64")];
        let b = vec![out_arch("lib", "x86_64"), out_arch("data", "noarch")];
        assert_eq!(super::record_target_arch(&a), super::record_target_arch(&b));
    }

    fn out(subpkg: &str, payload: &str) -> OutputRef {
        OutputRef {
            name: "acl".into(),
            subpkg: subpkg.into(),
            version: "2.3.2".into(),
            release: 7,
            arch: "x86_64".into(),
            payload_sha256: payload.into(),
        }
    }

    fn record_with_outputs(outputs: Vec<OutputRef>) -> Record {
        Record {
            buildroot: Header {
                kind: KIND.into(),
                schema: SCHEMA,
                build_id: "job-x".into(),
                registry: "base".into(),
                registry_sha: "0".into(),
                buildroot_repo: "Buildroot-1.5".into(),
                source_date_epoch: 0,
                published: 0,
                env_fingerprint: "sha256:0".into(),
                winning_probe: "make".into(),
                builder: "ur".into(),
                builder_version: "v0-test".into(),
                probe_policy_sha256: String::new(),
            },
            recipe: RecipeSection {
                name: "acl".into(),
                version: "2.3.2".into(),
                release: 7,
                source_sha256: "0".repeat(64),
                recipe_bundle_sha256: None,
            },
            input: vec![],
            output: outputs,
            sources: Vec::new(),
            license_ref: Vec::new(),
            signature: None,
        }
    }

    // 64-hex payload shas -- pkg_format::parse validates payload.sha256 length,
    // so the published pkg-metas assess loads must carry real-shaped hashes.
    fn hx(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn assess_full_manifest_matches_and_flags_divergence() {
        let (a, b, z) = (hx('a'), hx('b'), hx('c'));
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pkgmeta(root, "acl", "lib", "2.3.2", 7, "x86_64", &a);
        write_pkgmeta(root, "acl", "bin", "2.3.2", 7, "x86_64", &b);
        let record = record_with_outputs(vec![out("lib", &a), out("bin", &b)]);
        // lib reproduces exactly; bin's payload (hence manifest) diverges.
        let rebuilt = vec![
            mani("acl", "lib", "2.3.2", 7, "x86_64", &a),
            mani("acl", "bin", "2.3.2", 7, "x86_64", &z),
        ];
        let o = assess(root, &record, &rebuilt);
        assert_eq!(o.matched, vec!["acl/lib 2.3.2-7.x86_64"]);
        assert_eq!(o.diverged.len(), 1);
        assert_eq!(o.diverged[0].0, "acl/bin 2.3.2-7.x86_64");
        assert!(o.missing.is_empty() && o.extra.is_empty() && o.unverified.is_empty());
    }

    #[test]
    fn assess_signature_difference_alone_reproduces() {
        // The rebuild signs with an ephemeral key; a signature-only delta must
        // NOT count as a divergence under the full-manifest verdict.
        let a = hx('a');
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pkgmeta(root, "acl", "lib", "2.3.2", 7, "x86_64", &a);
        let record = record_with_outputs(vec![out("lib", &a)]);
        let mut rb = mani("acl", "lib", "2.3.2", 7, "x86_64", &a);
        rb.signature = pkg_format::Signature {
            algorithm: "ed25519".into(),
            public_key: "11".repeat(32),
            value: "22".repeat(64),
        };
        let o = assess(root, &record, &[rb]);
        assert_eq!(o.matched, vec!["acl/lib 2.3.2-7.x86_64"]);
        assert!(o.diverged.is_empty());
    }

    #[test]
    fn assess_reports_missing_and_extra() {
        let a = hx('a');
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pkgmeta(root, "acl", "lib", "2.3.2", 7, "x86_64", &a);
        let record = record_with_outputs(vec![out("lib", &a)]);
        // Rebuild emitted bin instead of the attested lib.
        let rebuilt = vec![mani("acl", "bin", "2.3.2", 7, "x86_64", &a)];
        let o = assess(root, &record, &rebuilt);
        assert_eq!(o.missing, vec!["acl/lib 2.3.2-7.x86_64"]);
        assert_eq!(o.extra, vec!["acl/bin 2.3.2-7.x86_64"]);
        assert!(o.matched.is_empty());
    }

    #[test]
    fn assemble_license_corpus_from_record_refs() {
        use pkg_format::provenance::LicenseRef;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Base");
        std::fs::create_dir_all(&root).unwrap();
        let text = b"CURL LICENSE TEXT";
        let sha = sha256_hex(text);
        let blob = repo_layout::license_ref_path(&root, &sha).unwrap();
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, text).unwrap();

        let mut record = record_with_outputs(vec![out("bin", &hx('a'))]);
        record.license_ref = vec![LicenseRef { spdx: "curl".into(), sha256: sha.clone() }];

        let work = tmp.path().join("work");
        let dir = assemble_license_corpus(&root, &record, &work).unwrap().unwrap();
        assert_eq!(std::fs::read(dir.join("curl.txt")).unwrap(), text);

        // A tampered blob is caught by the sha check.
        std::fs::write(&blob, b"tampered").unwrap();
        assert!(assemble_license_corpus(&root, &record, &work).is_err());

        // No license_ref -> None (caller falls back to --license-corpus).
        let bare = record_with_outputs(vec![out("bin", &hx('a'))]);
        assert!(assemble_license_corpus(&root, &bare, &work).unwrap().is_none());
    }

    #[test]
    fn assess_unverified_when_published_pkgmeta_absent() {
        // Payload matches the signed record but the published pkg-meta is gone,
        // so the full manifest cannot be compared -- not a clean pass.
        let a = hx('a');
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let record = record_with_outputs(vec![out("lib", &a)]);
        let rebuilt = vec![mani("acl", "lib", "2.3.2", 7, "x86_64", &a)];
        let o = assess(root, &record, &rebuilt);
        assert_eq!(o.unverified, vec!["acl/lib 2.3.2-7.x86_64"]);
        assert!(o.matched.is_empty() && o.diverged.is_empty());
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn desymlink_then_usrmerge_round_trips_lib64() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        // A lib-only floor: real /usr/lib, /usr/lib64 -> lib symlink.
        write_file(&tree.join("usr/lib/libc.so.6"), b"c");
        symlink("lib", tree.join("usr/lib64")).unwrap();

        // Reopen so an overlay can write /usr/lib64/*.
        desymlink_lib64(tree).unwrap();
        assert!(tree.join("usr/lib64").is_dir());
        assert!(!std::fs::symlink_metadata(tree.join("usr/lib64")).unwrap().file_type().is_symlink());
        write_file(&tree.join("usr/lib64/liboverlay.so"), b"o");

        // Re-collapse to the canonical single-libdir layout.
        usrmerge_lib64(tree).unwrap();
        let l64 = std::fs::symlink_metadata(tree.join("usr/lib64")).unwrap();
        assert!(l64.file_type().is_symlink());
        assert_eq!(std::fs::read_link(tree.join("usr/lib64")).unwrap(), Path::new("lib"));
        assert!(tree.join("usr/lib/liboverlay.so").is_file(), "overlay file merged into lib");
        assert!(tree.join("usr/lib/libc.so.6").is_file(), "pre-existing lib kept");
    }

    #[test]
    fn merge_dir_file_collision_keeps_dst_drops_src() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        write_file(&tree.join("usr/lib/libLTO.so"), b"overlay-wins");
        write_file(&tree.join("usr/lib64/libLTO.so"), b"seed-dropped");
        write_file(&tree.join("usr/lib64/liba.so"), b"a");
        usrmerge_lib64(tree).unwrap();
        assert_eq!(std::fs::read(tree.join("usr/lib/libLTO.so")).unwrap(), b"overlay-wins");
        assert!(tree.join("usr/lib/liba.so").is_file(), "lib64-only file still merged");
    }

    #[test]
    fn desymlink_and_usrmerge_are_noops_without_lib64() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        std::fs::create_dir_all(tree.join("usr")).unwrap();
        desymlink_lib64(tree).unwrap();
        usrmerge_lib64(tree).unwrap();
        assert!(!tree.join("usr/lib64").exists());
    }

    #[test]
    fn load_recipe_from_bundle_reconstructs_the_tree() {
        let repo = tempfile::tempdir().unwrap();
        // A minimal but valid recipe tree.
        let src = tempfile::tempdir().unwrap();
        std::fs::write(
            src.path().join("recipe.toml"),
            b"[recipe]\nname = \"bash\"\nversion = \"5.3\"\nrelease = 13\n\
              license_hint = \"GPL-3.0-or-later\"\n\n\
              [[source]]\nname = \"main\"\n\
              url = \"https://ftp.gnu.org/gnu/bash/bash-5.3.tar.gz\"\n\
              sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
        )
        .unwrap();

        let bytes = recipe_bundle::create(src.path()).unwrap();
        let sha = recipe_bundle::sha256_hex(&bytes);
        let dest = repo_layout::recipes_path(repo.path(), &sha).unwrap();
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(&dest, &bytes).unwrap();

        let (tree, _scratch) = load_recipe_from_bundle(repo.path(), &sha).unwrap();
        assert_eq!(tree.recipe.recipe.name, "bash");
        assert_eq!(tree.recipe.recipe.version, "5.3");
        assert_eq!(tree.recipe.recipe.release, 13);
    }

    #[test]
    fn load_recipe_from_bundle_rejects_a_tampered_bundle() {
        let repo = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        std::fs::write(
            src.path().join("recipe.toml"),
            b"[recipe]\nname = \"bash\"\nversion = \"5.3\"\nrelease = 13\n",
        )
        .unwrap();
        let bytes = recipe_bundle::create(src.path()).unwrap();
        let sha = recipe_bundle::sha256_hex(&bytes);
        // Store DIFFERENT bytes at the address the record would pin.
        let dest = repo_layout::recipes_path(repo.path(), &sha).unwrap();
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(&dest, b"not the bundle").unwrap();

        let err = load_recipe_from_bundle(repo.path(), &sha).unwrap_err();
        assert!(format!("{err}").contains("hashes to"), "{err}");
    }
}
