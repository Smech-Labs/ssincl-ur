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

mod fetch;
mod rebuild;

use fetch::*;
pub use rebuild::rebuild;
#[cfg(test)]
use rebuild::*;

/// A provenance record whose signature and output-binding to a specific
/// pkg-meta have already been checked. The shared trust prologue of
/// [`verify`] and [`rebuild()`]: neither may act on a record until the
/// signature holds over the canonical body AND the target pkg-meta appears
/// in the signed `[[output]]` (trusting the stub pointer alone admits a
/// manifest -> wrong-provenance confusion).
struct VerifiedRecord {
    manifest: pkg_format::Manifest,
    record: pkg_format::provenance::Record,
    record_sha: String,
    signed_by: String,
}

/// Input coordinates become cache paths, so a record naming `..` or an
/// absolute path is refused before anything is fetched or written.
/// pkg-format already refuses an unsafe `license_ref.spdx` at parse.
fn validate_paths(record: &pkg_format::provenance::Record) -> Result<(), Error> {
    let unsafe_field = |what: &str, v: &str| {
        Err(prov(format!("record names an unsafe path component in {what}: {v:?}")))
    };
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
/// build a NAME resolved to, or signed by a trusted key for a PATH.
struct Anchor<'a> {
    build: Option<&'a Build>,
    trusted: &'a BTreeSet<String>,
}

/// The build a NAME target resolved to.
enum Build {
    /// Installed here: the pkg-meta must be this manifest.
    Installed(pkg_format::Manifest),
    /// Not installed, so taken from the repo chain's TUF-verified index. A
    /// head carries no file list, so the pkg-meta must name the same build
    /// with the same payload and signature; that signature covers the whole
    /// manifest, so one that carries it and verifies is the one indexed.
    Published(pkg_format::Manifest),
}

/// Keys a PATH target's pkg-meta may be signed by: every key an installed
/// package is signed with, plus `--trust-key`.
fn trusted_signers(ctx: &Ctx, extra: &[String]) -> Result<BTreeSet<String>, Error> {
    let extra = crate::common::signers::canonical_keys(extra, Error::Provenance)?;
    // Never a refusal here: an installed target is anchored on the state, not
    // on this set, and an untrusted PATH target is refused by name later.
    let mut keys = crate::common::signers::learned(
        crate::common::signers::installed_signers(ctx),
        true,
        Error::Provenance,
    )?;
    keys.extend(extra);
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
    match anchor.build {
        Some(build) => {
            let (same, what) = match build {
                Build::Installed(m) => (
                    pkg_format::canonical_bytes(m) == pkg_format::canonical_bytes(manifest)
                        && m.signature == manifest.signature,
                    "the build installed here",
                ),
                Build::Published(head) => (
                    head.package == manifest.package
                        && head.payload.sha256 == manifest.payload.sha256
                        && head.signature == manifest.signature,
                    "the build the repo chain publishes",
                ),
            };
            if !same {
                // A cached copy that disagrees must not be reused next run.
                if meta_path.starts_with(provenance_cache_dir()) {
                    let _ = std::fs::remove_file(meta_path);
                }
                return Err(prov(format!(
                    "pkg-meta {} is not {what}; refusing to anchor on it",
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

/// What an SBOM projects from an installed (or composed) component's record:
/// the stub, the blob and its signature, and the output binding to exactly
/// `manifest` -- never the reproduction-completeness walk `verify` does.
pub(crate) fn attest(ctx: &Ctx, manifest: &pkg_format::Manifest) -> Result<sbom_core::Attestation, Error> {
    let p = &manifest.package;
    let target = format!("{}/{}", p.name, p.subpkg);
    let t = locate(ctx, &target, vec![(p.subpkg.clone(), Build::Installed(manifest.clone()))], None)?;
    let no_extra = BTreeSet::new();
    let v = load_verified_record(&t.root, &t.meta_path, &t.anchor(&no_extra))?;
    let record_url = t.served_by.as_deref().map(|base| {
        format!("{base}/provenance/{}/{}/{}", &v.record_sha[..2], &v.record_sha[2..4], v.record_sha)
    });
    Ok(sbom_core::Attestation {
        builder: v.record.buildroot.builder,
        builder_version: v.record.buildroot.builder_version,
        record_sha256: v.record_sha,
        record_url,
    })
}

pub fn verify(ctx: &Ctx, args: ProvVerifyArgs) -> Result<(), Error> {
    with_cache_trim(args.cache_size, || verify_in(ctx, args))
}

fn verify_in(ctx: &Ctx, args: ProvVerifyArgs) -> Result<(), Error> {
    let ctx = &with_extra_repos(ctx, &args.with_extra_repo)?;
    let target = resolve_target(ctx, &args.target, args.input_base.as_deref())?;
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
            Ok(dp) => match sha256_of(&dp) {
                Ok(got) => {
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
        let mp = match repo_layout::pkgs_path(
            &input_root,
            &input.name,
            &input.subpkg,
            &input.version,
            input.release as u64,
            &input.arch,
        ) {
            Ok(mp) => mp,
            Err(e) => {
                problems.push(format!("{}:{}/{} pkg-meta path: {e}", input.repo, input.name, input.subpkg));
                continue;
            }
        };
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

/// The record's builder version against this binary's, as the line a rebuild
/// opens with. `None` when they match; otherwise the framed warning, because a
/// divergence under a different replayer may not be the package's fault.
fn builder_mismatch_warning(h: &pkg_format::provenance::Header, ours: &str) -> Option<String> {
    if !h.builder_version.is_empty() && h.builder_version == ours {
        return None;
    }
    let bar = "!".repeat(72);
    Some(format!(
        "{bar}\n\
         WARNING: builder version mismatch\n  \
         record built by  {}\n  \
         replaying with   pkg {ours}\n\
         A divergence below may come from the replayer, not the package.\n\
         {bar}",
        builder_identity(h)
    ))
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
    with_cache_trim(args.cache_size, || download_sources_in(ctx, args))
}

fn download_sources_in(ctx: &Ctx, args: ProvDownloadSourcesArgs) -> Result<(), Error> {
    let ctx = &with_extra_repos(ctx, &args.with_extra_repo)?;
    let target = resolve_target(ctx, &args.target, None)?;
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
        copy_source(&blob_path, sha, &dest)?;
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
    /// The build a NAME resolved to; `None` for a target given as a path.
    build: Option<Build>,
    /// The configured repo URL the pkg-meta was fetched from; `None` when local.
    served_by: Option<String>,
    _guard: Option<FetcherGuard>,
}

impl Target {
    fn anchor<'a>(&'a self, trusted: &'a BTreeSet<String>) -> Anchor<'a> {
        Anchor { build: self.build.as_ref(), trusted }
    }
}

impl Build {
    fn manifest(&self) -> &pkg_format::Manifest {
        match self {
            Build::Installed(m) | Build::Published(m) => m,
        }
    }
}

/// Resolve `target` to a pkg-meta plus the repo root to read provenance under.
/// An existing file is that pkg-meta directly. Otherwise `target` is a package
/// NAME: its installed build, or, when it is not installed, the build the repo
/// chain pins for it. That build's pkg-meta is located first locally under
/// `--repo` (the server host, or a client that mirrored it), else fetched on
/// demand from a configured repo server into a local cache tree. Any output of
/// a build shares one provenance record, so the preferred subpkg (`bin` first)
/// is a fine anchor. An input repo no drop-in names is fetched from under
/// `input_base` when given, else beside the repo serving the target.
fn resolve_target(ctx: &Ctx, target: &str, input_base: Option<&str>) -> Result<Target, Error> {
    let as_path = Path::new(target);
    // An explicit path (contains a separator) that exists is a pkg-meta on
    // disk, used verbatim. A bare word is treated as an installed package NAME
    // first, so a stray same-named file in the cwd (`./attr`) never shadows the
    // installed `attr` package.
    if target.contains(std::path::MAIN_SEPARATOR) && as_path.is_file() {
        return Ok(Target {
            root: ctx.repo_dir.clone(),
            meta_path: as_path.to_path_buf(),
            build: None,
            served_by: None,
            _guard: None,
        });
    }

    let state = pkg_state::open_readonly(&ctx.state_root)?;
    let mut builds: Vec<(String, Build)> = state
        .list()
        .filter(|(id, _)| id.name == target)
        .map(|(id, m)| (id.subpkg.clone(), Build::Installed(m.clone())))
        .collect();
    if builds.is_empty() {
        // Not installed -- a bare pkg-meta filename in the cwd, else the
        // build the chain publishes under that name.
        if as_path.is_file() {
            return Ok(Target {
                root: ctx.repo_dir.clone(),
                meta_path: as_path.to_path_buf(),
                build: None,
                served_by: None,
                _guard: None,
            });
        }
        builds = published_builds(ctx, target)?;
    }
    if builds.is_empty() {
        return Err(Error::Resolve(format!(
            "{target} is not installed, not published by any configured repo, nor a pkg-meta path"
        )));
    }
    locate(ctx, target, builds, input_base)
}

/// The pkg-meta and record tree for one of `builds` (any subpkg of a build
/// shares its record, so `bin` first): local under `--repo`, else fetched
/// from the configured repo that serves it.
fn locate(
    ctx: &Ctx,
    target: &str,
    mut builds: Vec<(String, Build)>,
    input_base: Option<&str>,
) -> Result<Target, Error> {
    builds.sort_by_key(|(sub, _)| (sub != "bin", sub.clone()));
    let what = match builds[0].1 {
        Build::Installed(_) => "installed",
        Build::Published(_) => "published",
    };

    // Local first.
    for (i, (subpkg, b)) in builds.iter().enumerate() {
        let p = &b.manifest().package;
        let meta = repo_layout::pkgs_path(
            &ctx.repo_dir,
            &p.name,
            subpkg,
            &p.version,
            p.release.into(),
            &p.arch,
        )
        .map_err(|e| Error::Resolve(format!("{target}: {e}")))?;
        if meta.is_file() && meta.with_file_name("provenance.toml").is_file() {
            return Ok(Target {
                root: ctx.repo_dir.clone(),
                meta_path: meta,
                build: Some(builds.swap_remove(i).1),
                served_by: None,
                _guard: None,
            });
        }
    }

    // Remote: fetch from a configured repo server on demand. Probe each repo
    // (Base/Common/...) for the anchor pkg-meta; the one that serves it is the
    // publisher, and its base URL also reaches the sibling input repos. The
    // cache is per-user (not under root-owned --state-root) so this works
    // without sudo.
    let (subpkg, build) = builds.swap_remove(0);
    let p = build.manifest().package.clone();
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
            &subpkg,
            &p.version,
            p.release.into(),
            &p.arch,
        )
        .map_err(|e| Error::Resolve(format!("{target}: {e}")))?;
        let fetcher = Fetcher {
            tree_root: tree_root.clone(),
            base_url: input_base.map(|b| b.trim_end_matches('/').to_string()).unwrap_or(base),
            repo_urls: repo_urls.clone(),
        };
        // Already cached from a prior run, or fetch it now. A real fetch/write
        // failure (network, or an unwritable cache) is surfaced -- only a clean
        // 404 moves on to the next repo.
        let found = if meta_path.is_file() {
            verbose::log(2, format!("provenance: {}/{} cached from {name}", p.name, subpkg));
            true
        } else {
            match fetcher.fetch(&meta_path) {
                Ok(()) => {
                    verbose::log(2, format!("provenance: {}/{} fetched from {name}", p.name, subpkg));
                    true
                }
                Err(FetchError::NotFound) => {
                    verbose::log(2, format!("provenance: {name} does not carry it"));
                    false
                }
                Err(FetchError::Other(m)) => {
                    return Err(Error::Resolve(format!(
                        "fetching {}/{} {}-{}.{} from {name}: {m}",
                        p.name, subpkg, p.version, p.release, p.arch
                    )));
                }
            }
        };
        if found {
            return Ok(Target {
                root,
                meta_path,
                build: Some(build),
                served_by: Some(url.trim_end_matches('/').to_string()),
                _guard: Some(set_fetcher(fetcher)),
            });
        }
    }

    Err(Error::Resolve(format!(
        "{what} {target}: pkg-meta not found locally under {} nor served by any configured \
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

/// `ctx` with each `--with-extra-repo` drop-in appended below the configured
/// repos. Below, so a probe for the target reaches the repo that published it
/// before an extra one carrying the same coordinates under another signer.
fn with_extra_repos(ctx: &Ctx, files: &[PathBuf]) -> Result<Ctx, Error> {
    let mut ctx = ctx.clone();
    for file in files {
        let mut cfg = crate::common::repos::read_file(file).map_err(|e| Error::InvalidArg(e.to_string()))?;
        if ctx.configured.iter().any(|c| c.name == cfg.name) {
            return Err(Error::InvalidArg(format!(
                "{}: repo {} is already configured",
                file.display(),
                cfg.name
            )));
        }
        cfg.enabled = true;
        ctx.configured.push(cfg);
    }
    Ok(ctx)
}

/// The build of `name` the repo chain pins, one head per subpkg. Empty when
/// no configured repo publishes the name.
fn published_builds(ctx: &Ctx, name: &str) -> Result<Vec<(String, Build)>, Error> {
    let chain = crate::common::build_chain(ctx, false, crate::common::repo::Facet::Resolve)?;
    Ok(chain
        .subpkgs_of(name)
        .into_iter()
        .filter_map(|id| chain.pinned(&id).map(|m| (id.subpkg.clone(), Build::Published(m.clone()))))
        .collect())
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

/// A pkg-meta whose schema this pkg cannot read: a refusal that says what to
/// do, never a verdict on the build.
fn schema_refusal(what: &str, e: &pkg_format::Error) -> Option<Error> {
    match e {
        pkg_format::Error::SchemaTooNew { found, supported } => Some(prov(format!(
            "{what} is manifest schema {found}, and this pkg reads up to schema {supported}: \
             run `sudo pkg upgrade pkg`, then retry"
        ))),
        pkg_format::Error::SchemaRetired { found, min } => Some(prov(format!(
            "{what} is manifest schema {found}, which this pkg no longer reads (it reads {min} and later)"
        ))),
        _ => None,
    }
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
    fn load_pinned_policy_fetches_the_blob_on_a_thin_client() {
        use uds_http_testserver::{TestResponse, TestServer};
        let td = tempfile::tempdir().unwrap();
        let tree_root = td.path().join("cache");
        let sha = write_policy(&td.path().join("served"), TINY_POLICY.as_bytes());

        let server = TestServer::bind().unwrap();
        let port = server.addr().port();
        let handle = std::thread::spawn(move || {
            if let Some(req) = server.incoming().next() {
                let _ = req.respond(TestResponse::ok(TINY_POLICY.as_bytes().to_vec()));
            }
        });
        let _guard = set_fetcher(Fetcher {
            tree_root: tree_root.clone(),
            base_url: format!("http://127.0.0.1:{port}"),
            repo_urls: BTreeMap::new(),
        });
        let policy = super::load_pinned_policy(&tree_root.join("Base"), &sha).expect("fetched");
        assert_eq!(policy.fingerprint(), sha);
        handle.join().unwrap();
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

    #[test]
    fn builder_mismatch_warning_is_silent_only_on_an_exact_match() {
        assert!(super::builder_mismatch_warning(&hdr(7, "ur", "0.0.67", ""), "0.0.67").is_none());
        let w = super::builder_mismatch_warning(&hdr(7, "ur", "0.0.56-29-g199f89cc", ""), "0.0.67").unwrap();
        assert!(w.contains("WARNING: builder version mismatch"));
        assert!(w.contains("record built by  ur 0.0.56-29-g199f89cc"));
        assert!(w.contains("replaying with   pkg 0.0.67"));
        let w = super::builder_mismatch_warning(&hdr(5, "", "", ""), "").unwrap();
        assert!(w.contains("unknown (record predates schema 6)"));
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
        let path = repo_layout::pkgs_path(root, name, subpkg, ver, rel as u64, arch).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        (path, sha256_hex(&bytes))
    }

    #[test]
    fn an_upper_case_trust_key_is_trusted_as_the_manifest_spells_it() {
        let tmp = tempfile::tempdir().unwrap();
        let key = pkg_sign::encode_pubkey(&pkg_sign::generate().0);
        let keys = trusted_signers(&Ctx::for_test(&tmp.path().join("absent")), &[key.to_uppercase()]).unwrap();
        assert!(keys.contains(&key), "{keys:?}");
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

        let ctx = Ctx::for_test(&root);
        verify_in(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust(), input_base: None, with_extra_repo: Vec::new(), cache_size: 0 })
            .unwrap_or_else(|e| panic!("clean record should verify: {e}"));

        // Tamper the input payload -> reproduction-incomplete.
        std::fs::write(&dp, b"tampered").unwrap();
        let err = verify_in(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust(), input_base: None, with_extra_repo: Vec::new(), cache_size: 0 }).unwrap_err();
        assert!(
            matches!(&err, Error::Provenance(m) if m.contains("INCOMPLETE") && m.contains("corrupt")),
            "{err:?}"
        );
    }

    #[test]
    fn a_corrupt_or_missing_input_pkg_meta_or_payload_is_named() {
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
        let ctx = Ctx::for_test(&root);
        let verify = || {
            match verify_in(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust(), input_base: None, with_extra_repo: Vec::new(), cache_size: 0 }) {
                Err(Error::Provenance(m)) => m,
                other => panic!("want a provenance refusal, got {other:?}"),
            }
        };
        let mp = repo_layout::pkgs_path(&root, "zlib", "lib", "1.3.2", 10, "x86_64").unwrap();

        std::fs::write(&mp, b"other bytes").unwrap();
        let m = verify();
        assert!(m.contains("INCOMPLETE") && m.contains("Base:zlib/lib pkg-meta corrupt: want"), "{m}");
        assert!(!m.contains("payload"), "{m}");

        std::fs::remove_file(&mp).unwrap();
        let m = verify();
        assert!(m.contains("Base:zlib/lib pkg-meta MISSING"), "{m}");

        std::fs::remove_file(&dp).unwrap();
        let m = verify();
        assert!(m.contains("Base:zlib/lib payload MISSING") && m.contains("2 problem(s)"), "{m}");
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
    /// Signs `record`, stores its blob and writes the stub beside `out_meta`.
    fn publish_record(root: &Path, out_meta: &Path, record: &mut Record) -> String {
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
        record_sha
    }

    #[test]
    fn an_sbom_attestation_names_the_builder_without_walking_the_inputs() {
        let (_tmp, root, out_meta, dp, mut record) = record_fixture();
        record.buildroot.builder = "dispatch".into();
        let record_sha = publish_record(&root, &out_meta, &mut record);
        // An input missing from the repo fails verify, but not attest: it
        // reads the record, not the reproduction.
        std::fs::remove_file(&dp).unwrap();
        let ctx = Ctx::for_test(&root);
        let manifest = read_manifest(&out_meta).unwrap();
        let a = attest(&ctx, &manifest).unwrap();
        assert_eq!(a.builder, "dispatch");
        assert_eq!(a.builder_version, "v0-test");
        assert_eq!(a.record_sha256, record_sha);
        assert_eq!(a.record_url, None, "a local repo has no published URL");

        // A different build of the same coordinates is not what the record binds.
        let mut other = manifest.clone();
        other.payload.sha256 = "dd".repeat(32);
        assert!(attest(&ctx, &other).is_err());
    }

    /// More components than fetch threads, every other one a build the
    /// record does not bind: each answer lands at its own component.
    #[test]
    fn sbom_attestations_in_parallel_keep_each_answer_with_its_component() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let record_sha = publish_record(&root, &out_meta, &mut record);
        let ctx = Ctx::for_test(&root);
        let good = read_manifest(&out_meta).unwrap();
        let mut bad = good.clone();
        bad.payload.sha256 = "dd".repeat(32);
        let id = pkg_resolve::PackageId::new("acl", "lib");
        let manifests: Vec<_> = (0..20)
            .map(|i| (id.clone(), if i % 2 == 0 { good.clone() } else { bad.clone() }))
            .collect();
        let found = crate::cmd::sbom::attestations(&ctx, &manifests, true);
        assert_eq!(found.keys().copied().collect::<Vec<_>>(), (0..20).step_by(2).collect::<Vec<_>>());
        assert!(found.values().all(|a| a.record_sha256 == record_sha));
        assert!(crate::cmd::sbom::attestations(&ctx, &manifests, false).is_empty());
    }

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

        let ctx = Ctx::for_test(&root);
        let err = verify_in(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust(), input_base: None, with_extra_repo: Vec::new(), cache_size: 0 })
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

        let ctx = Ctx::for_test(&root);
        let err = verify_in(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust(), input_base: None, with_extra_repo: Vec::new(), cache_size: 0 });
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

        let ctx = Ctx::for_test(&root);
        let err = verify_in(&ctx, ProvVerifyArgs { target: out_meta.display().to_string(), trust_key: test_trust(), input_base: None, with_extra_repo: Vec::new(), cache_size: 0 })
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

    #[test]
    fn url_for_refuses_a_path_outside_or_climbing_out_of_the_cache_root() {
        let f = Fetcher {
            tree_root: PathBuf::from("/cache/prov"),
            base_url: "http://h/Sandcastle".into(),
            repo_urls: BTreeMap::new(),
        };
        let other = |p: &str| match f.url_for(Path::new(p)) {
            Err(FetchError::Other(m)) => m,
            Err(FetchError::NotFound) => panic!("{p}: NotFound"),
            Ok(u) => panic!("{p}: mapped to {u}"),
        };
        assert!(other("/elsewhere/Base/data/x").contains("outside the provenance cache root"));
        assert!(other("/cache/prov/Base/../../etc/passwd").contains("climbs out"));
        assert_eq!(f.url_for(Path::new("/cache/prov/Base/data/x")).ok(), Some("http://h/Sandcastle/Base/data/x".into()));
    }

    fn drop_in(dir: &Path, file: &str, body: &str) -> PathBuf {
        let p = dir.join(file);
        std::fs::write(&p, body).unwrap();
        p
    }

    const BUILDROOT: &str = "name = \"Buildroot-6.4\"\nurl = \"http://h/Buildroot-6.4\"\n\
                             tuf_root = \"/t/br\"\nenabled = false\nprovenance_only = true\n";

    // Below the configured chain, and active even when the file parks it or
    // keeps it out of every other command.
    #[test]
    fn an_extra_repo_is_added_below_the_configured_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let common = drop_in(tmp.path(), "common.toml", "name = \"Common\"\nurl = \"http://h/Common\"\ntuf_root = \"/t/c\"\n");
        let mut ctx = Ctx::for_test(tmp.path());
        ctx.configured = vec![crate::common::repos::read_file(&common).unwrap()];
        let extra = drop_in(tmp.path(), "br.toml", BUILDROOT);
        let got = with_extra_repos(&ctx, &[extra]).unwrap();
        let names: Vec<&str> = got.configured.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["Common", "Buildroot-6.4"]);
        assert!(got.configured[1].enabled);
        assert!(got.configured[1].provenance_only);
        assert_eq!(got.configured[1].url.as_deref(), Some("http://h/Buildroot-6.4"));
        assert_eq!(ctx.configured.len(), 1);
    }

    #[test]
    fn an_extra_repo_may_not_shadow_a_configured_name() {
        let tmp = tempfile::tempdir().unwrap();
        let extra = drop_in(tmp.path(), "br.toml", BUILDROOT);
        let mut ctx = Ctx::for_test(tmp.path());
        ctx.configured = vec![crate::common::repos::read_file(&extra).unwrap()];
        let err = with_extra_repos(&ctx, &[extra]).err().unwrap();
        assert!(matches!(&err, Error::InvalidArg(m) if m.contains("already configured")), "{err:?}");
    }

    #[test]
    fn an_extra_repo_is_validated_like_a_drop_in() {
        let tmp = tempfile::tempdir().unwrap();
        let extra = drop_in(tmp.path(), "br.toml", "name = \"Buildroot-6.4\"\nurl = \"http://h/Buildroot-6.4\"\n");
        let err = with_extra_repos(&Ctx::for_test(tmp.path()), &[extra]).err().unwrap();
        assert!(matches!(&err, Error::InvalidArg(m) if m.contains("br.toml") && m.contains("tuf_root")), "{err:?}");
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

    /// The `\x40` of an @-locale subpkg dir is a literal backslash, which
    /// ureq's URL parser rewrites to `/`; every such pkg-meta 404'd and its
    /// output read as UNVERIFIED (gdk-pixbuf lang/be@latin and the rest).
    #[test]
    fn an_at_locale_subpkg_is_percent_encoded_in_the_url() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let mut urls = BTreeMap::new();
        urls.insert("Sandcastle-Common".to_string(), "http://h/Sandcastle/Common".to_string());
        let f = Fetcher { tree_root: root.clone(), base_url: "http://h/Sandcastle".into(), repo_urls: urls };
        let p = repo_layout::pkgs_path(&root.join("Sandcastle-Common"), "gdk-pixbuf", "lang/be@latin", "2.44.8", 3, "noarch")
            .unwrap();
        assert_eq!(
            f.url_for(&p).ok(),
            Some("http://h/Sandcastle/Common/pkgs/gdk-pixbuf/lang/be%5Cx40latin/2.44.8/3/noarch/pkg-meta".into())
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
        use uds_http_testserver::{TestResponse, TestServer};
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("provenance-cache");
        let body = b"served-record-bytes".to_vec();

        let server = TestServer::bind().unwrap();
        let port = server.addr().port();
        let served = body.clone();
        let handle = std::thread::spawn(move || {
            if let Some(req) = server.incoming().next() {
                // Path maps <tree_root>/Common/provenance/ab/cd/abcd ->
                // <base>/Common/provenance/ab/cd/abcd.
                assert_eq!(req.url(), "/Common/provenance/ab/cd/abcd");
                let _ = req.respond(TestResponse::ok(served.clone()));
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
        use uds_http_testserver::{TestResponse, TestServer};
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");

        // A server that 404s everything.
        let server = TestServer::bind().unwrap();
        let port = server.addr().port();
        let handle = std::thread::spawn(move || {
            if let Some(req) = server.incoming().next() {
                let _ = req.respond(TestResponse::empty(404));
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
        use uds_http_testserver::{TestResponse, TestServer};
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");
        let body = b"the-correct-payload-bytes".to_vec();
        let sha = sha256_hex(&body);
        let rel = format!("Base/data/{}/{}/{}", &sha[..2], &sha[2..4], sha);

        // A server that first serves WRONG bytes, then the correct ones.
        let server = TestServer::bind().unwrap();
        let port = server.addr().port();
        let good = body.clone();
        let handle = std::thread::spawn(move || {
            if let Some(req) = server.incoming().next() {
                let _ = req.respond(TestResponse::ok(b"truncated".to_vec()));
            }
            if let Some(req) = server.incoming().next() {
                let _ = req.respond(TestResponse::ok(good.clone()));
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

    /// A loopback server answering every GET with `body`, counting requests.
    fn serve_always(body: Vec<u8>) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let server = uds_http_testserver::TestServer::bind().unwrap();
        let url = format!("http://127.0.0.1:{}", server.addr().port());
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        std::thread::spawn(move || {
            for req in server.incoming() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = req.respond(uds_http_testserver::TestResponse::ok(body.clone()));
            }
        });
        (url, hits)
    }

    /// Read `rel` under a fresh cache tree through the fetcher, on a thread of
    /// its own (the fetcher is thread-local) so an entry that blocks fails the
    /// test instead of hanging it. `plant` lays out the cache first.
    fn read_through_cache(
        body: &[u8],
        rel: &str,
        plant: impl FnOnce(&Path) + Send + 'static,
    ) -> (Vec<u8>, usize, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");
        let target = tree_root.join(rel);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        plant(&target);
        let (url, hits) = serve_always(body.to_vec());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _guard = set_fetcher(Fetcher { tree_root, base_url: url, repo_urls: BTreeMap::new() });
            let _ = tx.send(read(&target).map_err(|e| e.to_string()));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("a cache entry that is not a regular file must not block the read")
            .expect("read through the cache");
        (got, hits.load(std::sync::atomic::Ordering::SeqCst), tmp)
    }

    fn blob_rel(body: &[u8]) -> String {
        let sha = sha256_hex(body);
        format!("Base/data/{}/{}/{}", &sha[..2], &sha[2..4], sha)
    }

    #[test]
    fn a_verified_hit_is_served_without_a_request() {
        let body = b"payload".to_vec();
        let planted = body.clone();
        let (got, hits, _tmp) = read_through_cache(&body, &blob_rel(&body), move |t| {
            std::fs::write(t, &planted).unwrap();
        });
        assert_eq!(got, body);
        assert_eq!(hits, 0);
    }

    #[test]
    fn a_blob_linked_to_an_endless_device_is_refetched_not_read() {
        let body = b"payload".to_vec();
        let (got, hits, tmp) = read_through_cache(&body, &blob_rel(&body), |t| {
            std::os::unix::fs::symlink("/dev/zero", t).unwrap();
        });
        assert_eq!(got, body);
        assert_eq!(hits, 1);
        let entry = tmp.path().join("cache").join(blob_rel(&body));
        assert!(std::fs::symlink_metadata(entry).unwrap().is_file());
    }

    #[test]
    fn a_fifo_in_place_of_a_manifest_is_refetched_not_opened() {
        let rel = "Base/pkgs/x/bin/1/1/x86_64/pkg-meta";
        let (got, hits, _tmp) = read_through_cache(b"manifest", rel, |t| {
            rustix::fs::mkfifoat(rustix::fs::CWD, t, rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        });
        assert_eq!(got, b"manifest");
        assert_eq!(hits, 1);
    }

    #[test]
    fn a_symlinked_manifest_is_never_followed() {
        let rel = "Base/pkgs/x/bin/1/1/x86_64/pkg-meta";
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("elsewhere");
        std::fs::write(&victim, b"planted").unwrap();
        let link_to = victim.clone();
        let (got, hits, _tmp) = read_through_cache(b"manifest", rel, move |t| {
            std::os::unix::fs::symlink(&link_to, t).unwrap();
        });
        assert_eq!(got, b"manifest");
        assert_eq!(hits, 1);
        assert_eq!(std::fs::read(&victim).unwrap(), b"planted");
    }

    #[test]
    fn open_fetched_hands_back_the_descriptor_it_verified() {
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");
        let body = b"payload".to_vec();
        let target = tree_root.join(blob_rel(&body));
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"rotten").unwrap();
        let (url, hits) = serve_always(body.clone());
        let _guard = set_fetcher(Fetcher { tree_root, base_url: url, repo_urls: BTreeMap::new() });
        let mut f = open_fetched(&target).unwrap().expect("inside the cache tree");
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got, body);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(open_fetched(&tmp.path().join("work/x")).unwrap().is_none());
    }

    #[test]
    fn a_rejected_transfer_leaves_no_temp_file() {
        let tmp = tempfile::tempdir().unwrap();
        let tree_root = tmp.path().join("cache");
        let target = tree_root.join(blob_rel(b"the real bytes"));
        let (url, _hits) = serve_always(b"something else".to_vec());
        let f = Fetcher { tree_root, base_url: url, repo_urls: BTreeMap::new() };
        assert!(matches!(f.fetch(&target), Err(FetchError::Other(m)) if m.contains("corrupt")));
        let shard = target.parent().unwrap();
        assert_eq!(std::fs::read_dir(shard).unwrap().count(), 0);
    }

    fn source_fixture(stored: &[u8], named: &[u8]) -> (tempfile::TempDir, PathBuf, String, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let sha = sha256_hex(named);
        let blob = repo_layout::sources_path(&tmp.path().join("repo"), &sha).unwrap();
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, stored).unwrap();
        let dst = autobuilder_core::cache_path(&tmp.path().join("work/cache"), &sha).unwrap();
        (tmp, blob, sha, dst)
    }

    #[test]
    fn a_copied_source_lands_whole_and_alone() {
        let (_t, blob, sha, dst) = source_fixture(b"tarball", b"tarball");
        copy_source(&blob, &sha, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"tarball");
        assert_eq!(std::fs::read_dir(dst.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_corrupt_stored_source_copies_nothing() {
        let (_t, blob, sha, dst) = source_fixture(b"tampered", b"tarball");
        let err = copy_source(&blob, &sha, &dst).unwrap_err().to_string();
        assert!(err.contains("corrupt"), "{err}");
        assert_eq!(std::fs::read_dir(dst.parent().unwrap()).unwrap().count(), 0);
    }

    // verify reports a mismatch rather than failing, so a local payload's
    // real digest has to come back, whatever its name says.
    #[test]
    fn a_local_payload_hashes_to_its_bytes_not_its_name() {
        let (_t, blob, sha, _dst) = source_fixture(b"tampered", b"payload");
        assert_eq!(sha256_of(&blob).unwrap(), sha256_hex(b"tampered"));
        assert_ne!(sha256_of(&blob).unwrap(), sha);
    }

    #[test]
    fn a_missing_stored_source_is_named_missing() {
        let (_t, blob, sha, dst) = source_fixture(b"tarball", b"tarball");
        std::fs::remove_file(&blob).unwrap();
        let err = copy_source(&blob, &sha, &dst).unwrap_err().to_string();
        assert!(err.contains("MISSING"), "{err}");
    }

    #[test]
    fn a_local_failure_reading_a_source_is_not_named_missing() {
        let (_t, blob, sha, dst) = source_fixture(b"tarball", b"tarball");
        let under_a_file = blob.join("x");
        let err = copy_source(&under_a_file, &sha, &dst).unwrap_err().to_string();
        assert!(err.contains("unreadable") && !err.contains("MISSING"), "{err}");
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

    fn refusal(root: &Path, out_meta: &Path, build: Option<&Build>, trusted: &[String]) -> String {
        let trusted: BTreeSet<String> = trusted.iter().cloned().collect();
        match load_verified_record(root, out_meta, &Anchor { build, trusted: &trusted }) {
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
        let installed = Build::Installed(signed(installed));
        let e = refusal(&root, &out_meta, Some(&installed), &[]);
        assert!(e.contains("not the build installed here"), "{e}");
    }

    // A package that is not installed anchors on the chain's index head, which
    // has no file list. The head's own signature is what binds the pkg-meta,
    // so no --trust-key is needed and no other build passes.
    #[test]
    fn a_published_head_anchors_the_pkg_meta_it_signs_and_no_other() {
        let (_tmp, root, out_meta, _dp, mut record) = record_fixture();
        let (_, sk) = test_key();
        seal(&root, &out_meta, &mut record, Some(&sk));
        let mut head = read_manifest(&out_meta).unwrap();
        head.files.clear();
        let none: BTreeSet<String> = BTreeSet::new();
        let anchor = Anchor { build: Some(&Build::Published(head.clone())), trusted: &none };
        assert!(load_verified_record(&root, &out_meta, &anchor).is_ok());

        let mut other = head;
        other.payload.sha256 = "ee".repeat(32);
        let e = refusal(&root, &out_meta, Some(&Build::Published(signed(other))), &[]);
        assert!(e.contains("not the build the repo chain publishes"), "{e}");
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
            let err = match load_verified_record(&root, &out_meta, &Anchor { build: None, trusted: &test_trust().into_iter().collect() }) {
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
    fn an_in_tree_source_is_not_looked_for_in_the_sources_store() {
        let src = |sha: &str, origin| autobuilder_core::Source {
            name: "main".into(),
            sha256: sha.into(),
            unpack_to: PathBuf::from("."),
            origin,
        };
        let mut record = record_with_outputs(Vec::new());
        record.recipe.source_sha256 = "a".repeat(64);
        let in_tree = [src(&"a".repeat(64), autobuilder_core::SourceOrigin::InTree { path: "source".into() })];
        assert!(remote_sources(&record, &in_tree).is_empty());
        let remote = [src(&"a".repeat(64), autobuilder_core::SourceOrigin::Remote { url: "https://x/y.tar.gz".into() })];
        assert_eq!(remote_sources(&record, &remote).len(), 1);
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

        let ctx = Ctx::for_test(&root);
        let out = tmp.path().join("srcout");
        download_sources_in(
            &ctx,
            ProvDownloadSourcesArgs {
                target: out_meta.display().to_string(),
                trust_key: test_trust(),
                out: out.clone(),
                with_extra_repo: Vec::new(),
                cache_size: 0,
            },
        )
        .unwrap();
        // Written under the recipe source name, bytes intact.
        assert_eq!(std::fs::read(out.join("main")).unwrap(), src_bytes);

        // Tamper the source blob -> sha-verify fails.
        let sp = repo_layout::sources_path(&root, &src_sha).unwrap();
        std::fs::write(&sp, b"tampered").unwrap();
        let err = download_sources_in(
            &ctx,
            ProvDownloadSourcesArgs {
                target: out_meta.display().to_string(),
                trust_key: test_trust(),
                out,
                with_extra_repo: Vec::new(),
                cache_size: 0,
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

        let err = download_sources_in(
            &Ctx::for_test(&root),
            ProvDownloadSourcesArgs {
                target: out_meta.display().to_string(),
                trust_key: test_trust(),
                out: tmp.path().join("srcout"),
                with_extra_repo: Vec::new(),
                cache_size: 0,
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

    #[test]
    fn the_human_report_carries_every_unclean_output_and_its_delta() {
        let record = record_with_outputs(Vec::new());
        let report = Outcome {
            matched: vec!["acl/bin 2.3.2-7.x86_64".into()],
            diverged: vec![("acl/lib 2.3.2-7.x86_64".into(), "files: 1/2 content changed\n  ~ /usr/lib/libacl.so.1".into())],
            unverified: vec!["acl/lang/sr@latin 2.3.2-7.noarch".into()],
            ..Outcome::default()
        };
        let text = human_report(&record, "rec", "key", &report, false);
        assert!(text.starts_with("rebuild DIVERGED acl-2.3.2 rel 7"), "{text}");
        assert!(text.contains("    ok         acl/bin 2.3.2-7.x86_64\n"));
        assert!(text.contains("    UNVERIFIED acl/lang/sr@latin 2.3.2-7.noarch: payload matched"));
        assert!(text.contains("    DIVERGED   acl/lib 2.3.2-7.x86_64  [ - = attested,  + = rebuilt ]\n"));
        assert!(text.contains("      files: 1/2 content changed\n        ~ /usr/lib/libacl.so.1\n"), "{text}");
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

    #[test]
    fn a_sibling_pkg_meta_at_a_newer_schema_refuses_before_the_rebuild() {
        let (a, b) = (hx('a'), hx('b'));
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pkgmeta(root, "acl", "lib", "2.3.2", 7, "x86_64", &a);
        let (bin, _) = write_pkgmeta(root, "acl", "bin", "2.3.2", 7, "x86_64", &b);
        let record = record_with_outputs(vec![out("lib", &a), out("bin", &b)]);
        super::rebuild::refuse_unreadable_outputs(root, &record).unwrap();

        let newer = pkg_format::SCHEMA + 1;
        let mut bytes = format!("schema = {newer}\n").into_bytes();
        bytes.extend(std::fs::read(&bin).unwrap());
        std::fs::write(&bin, bytes).unwrap();
        let err = super::rebuild::refuse_unreadable_outputs(root, &record).unwrap_err().to_string();
        assert!(err.contains("acl/bin 2.3.2-7.x86_64"), "{err}");
        assert!(err.contains(&format!("schema {newer}")), "{err}");
        assert!(err.contains("sudo pkg upgrade pkg"), "{err}");
        assert!(!err.contains("DIVERGED"), "{err}");

        // The target itself, read through read_manifest, says the same.
        let err = super::fetch::read_manifest(&bin).unwrap_err().to_string();
        assert!(err.contains("sudo pkg upgrade pkg"), "{err}");
    }

    #[test]
    fn a_changed_payload_without_a_published_pkg_meta_diverges() {
        let tmp = tempfile::tempdir().unwrap();
        let record = record_with_outputs(vec![out("lib", &hx('a'))]);
        let rebuilt = vec![mani("acl", "lib", "2.3.2", 7, "x86_64", &hx('b'))];
        let o = assess(tmp.path(), &record, &rebuilt);
        assert_eq!(o.diverged.len(), 1, "{:?}", o.diverged);
        assert!(o.diverged[0].1.contains("published pkg-meta absent"), "{}", o.diverged[0].1);
        assert!(o.unverified.is_empty() && o.matched.is_empty());
    }

    #[test]
    fn only_an_all_matched_rebuild_is_reproduced() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::for_test(tmp.path());
        let record = record_with_outputs(vec![out("lib", &hx('a'))]);
        let meta = tmp.path().join("pkg-meta");
        let clean = Outcome { matched: vec!["acl/lib".into()], ..Default::default() };
        emit_rebuild_report(&ctx, &meta, &record, "rec", "key", clean).unwrap();
        for (o, want) in [
            (Outcome { missing: vec!["acl/lib".into()], ..Default::default() }, "0 diverged, 1 missing"),
            (Outcome { extra: vec!["acl/bin".into()], ..Default::default() }, "1 extra"),
            (Outcome { unverified: vec!["acl/lib".into()], ..Default::default() }, "1 unverified"),
            (Outcome { diverged: vec![("acl/lib".into(), "d".into())], ..Default::default() }, "1 diverged"),
        ] {
            let e = emit_rebuild_report(&ctx, &meta, &record, "rec", "key", o).unwrap_err().to_string();
            assert!(e.contains("rebuild DIVERGED") && e.contains(want), "{e}");
        }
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
