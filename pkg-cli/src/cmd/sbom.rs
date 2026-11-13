//! `pkg sbom` -- what is in this system, in the formats an auditor's tooling
//! reads, and the same projection emitted beside a composed artifact.
//!
//! The component list is not discovered: it is the installed set from
//! pkg-state, or the closure `compose` resolved. Nothing scans the produced
//! tree, which is the whole difference between an SBOM a build can stand
//! behind and one reconstructed from a finished binary.
//!
//! All the projection lives in `sbom-core`, which both entry points here call.
//! Two places building "almost the same" document is the drift this crate
//! exists to avoid, and it is the same lesson compose-core learned: one
//! model, and the backends differ only in the serializer.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_resolve::PackageId;
use sbom_core::{Component, Document, Format, Generation, Subject, Tool};

use crate::cli::SbomArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{depgraph::DepGraph, verbose};

pub fn run(ctx: &Ctx, args: SbomArgs) -> Result<(), Error> {
    if let Some(path) = &args.verify {
        return verify(ctx, path, &args.trust_key);
    }
    let formats = parse_formats(&args.format)?;
    let key = args.sign_key.as_deref().map(super::keygen::read_key).transpose()?;
    let mut doc = installed_document(ctx, &args.name, &suppliers(ctx, false), args.provenance)?;
    doc.author = key.as_ref().map(|k| pkg_sign::encode_pubkey(&k.public_key()));
    verbose::log(1, format!("sbom: {} component(s)", doc.components.len()));

    match &args.output {
        // One document to stdout: a report, pipeable into jq or a scanner.
        None => {
            if formats.len() > 1 {
                return Err(Error::Sbom(
                    "two formats cannot share one stream; pass --output to write both".to_string(),
                ));
            }
            print!("{}", formats[0].render(&doc));
            Ok(())
        }
        // A path: one file per format, the extension saying which.
        Some(dir_or_file) => {
            for f in &formats {
                let path = sidecar_path(dir_or_file, *f, formats.len() > 1);
                for written in write_signed(&path, *f, &doc, key.as_ref())? {
                    if !ctx.json {
                        println!("{}", written.display());
                    }
                }
            }
            Ok(())
        }
    }
}

/// The installed set as a document.
///
/// `name` is what the document calls its subject. A machine has no identity
/// pkg can read that is not a guess -- hostnames move, machine-ids are not
/// public -- so the caller says, and the default says nothing more than what
/// it is.
fn installed_document(
    ctx: &Ctx,
    name: &Option<String>,
    suppliers: &BTreeMap<String, Supplier>,
    provenance: bool,
) -> Result<Document, Error> {
    let state =
        pkg_state::open_readonly(&ctx.state_root)?;
    // Every change to the installed set is a committed transaction, so its
    // number is the revision that rises exactly when this document would.
    let version = state.history()?.newest().map(|r| r.seq);
    let manifests: Vec<(PackageId, Manifest)> = state
        .list()
        .map(|(id, m)| (PackageId::new(id.name.clone(), id.subpkg.clone()), m.clone()))
        .collect();
    Ok(document(
        Subject::InstalledSystem,
        name.clone().unwrap_or_else(|| "installed-system".to_string()),
        &manifests,
        suppliers,
        &attestations(ctx, &manifests, provenance),
        // A report of a live system legitimately says "now" -- but a build
        // that pins the epoch gets what it pinned, so a composed root's own
        // `pkg sbom` can still reproduce.
        sbom_core::source_date_epoch().unwrap_or_else(now),
        version,
    ))
}

/// The closure's manifests, pulled out before the backend consumes it.
///
/// Split from [`emit_sidecars`] because `compose_core::compose` takes the closure by
/// value and the sidecar must only be written once the artifact exists: a
/// document describing something that was never produced is worse than no
/// document. So the facts are collected first and rendered after.
pub fn collect_closure(
    closure: &pkg_resolve::Closure,
    repo_idx: &pkg_resolve::RepoIndex,
) -> Result<Vec<(PackageId, Manifest)>, Error> {
    let mut out: Vec<(PackageId, Manifest)> = Vec::with_capacity(closure.install.len());
    for s in &closure.install {
        match repo_idx.exact(s) {
            Some(m) => out.push((s.id.clone(), (*m).clone())),
            // The index is built from this closure, so a miss is a bug here
            // rather than a package problem -- and a document quietly missing
            // a component is precisely what an SBOM must never be.
            None => {
                return Err(Error::Sbom(format!(
                    "no manifest for {}/{} {}-{} in the closure index",
                    s.id.name, s.id.subpkg, s.version, s.release
                )))
            }
        }
    }
    Ok(out)
}

/// Write the sidecars for a composed artifact: an SBOM per format, and the
/// licence report when `licenses` is set.
///
/// The licence report sits beside the SBOM rather than inside it: the SBOM
/// states every declared expression exactly, in a format an auditor's tooling
/// already reads, and bending it to also carry per-file scanner evidence would
/// be bending a standard to hold something it does not model.
pub fn emit_sidecars(
    ctx: &Ctx,
    reports: &crate::cli::ArtifactReports,
    kind: &str,
    artifact: &Path,
    manifests: &[(PackageId, Manifest)],
) -> Result<(), Error> {
    let name = artifact
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| artifact.display().to_string());
    if !reports.sbom.is_empty() {
        let formats = parse_formats(&reports.sbom)?;
        let key = reports.sbom_sign_key.as_deref().map(super::keygen::read_key).transpose()?;
        let mut doc = document(
            Subject::Composition { kind: kind.to_string() },
            name.clone(),
            manifests,
            &suppliers(ctx, true),
            &attestations(ctx, manifests, reports.sbom_provenance),
            // A document shipping alongside an artifact has to reproduce with
            // it, so there is no wall-clock fallback: an unset
            // SOURCE_DATE_EPOCH means the epoch, as it does for every other
            // timestamp a compose pins.
            reports.sbom_date.or_else(sbom_core::source_date_epoch).unwrap_or(0),
            reports.sbom_version,
        );
        doc.author = key.as_ref().map(|k| pkg_sign::encode_pubkey(&k.public_key()));
        doc.title = reports.sbom_subject.title.clone();
        doc.release = reports.sbom_subject.release.clone();
        doc.supplier = reports.sbom_subject.supplier.clone();
        verbose::log(1, format!("sbom: {} component(s)", doc.components.len()));
        for f in &formats {
            let path = beside(artifact, f.extension());
            for written in write_signed(&path, *f, &doc, key.as_ref())? {
                if !ctx.json {
                    println!("  sbom: {}", written.display());
                }
            }
            if kind == "oci" {
                attach_to_image(artifact, *f, &doc, key.as_ref())?;
                if !ctx.json {
                    println!("  sbom: attached to {} as an OCI referrer", artifact.display());
                }
            }
        }
    }
    if reports.licenses {
        let body = crate::cmd::license::composition_report(kind, &name, manifests);
        let path = beside(artifact, "licenses.json");
        write_document(&path, &body)?;
        if !ctx.json {
            println!("  licenses: {}", path.display());
        }
    }
    Ok(())
}

/// A device target publishes no file, so there is nowhere beside it to put a
/// sidecar. Refused early, before a multi-minute compose, rather than
/// discovered at the end.
pub fn refuse_device_target(reports: &crate::cli::ArtifactReports) -> Result<(), Error> {
    if reports.sbom.is_empty() && !reports.licenses {
        return Ok(());
    }
    Err(Error::Sbom(
        "--sbom and --licenses write a document beside the artifact, and a --target device \
         publishes no file. Compose to --output and write the device from that, or run \
         `pkg sbom` against the installed system once it boots"
            .to_string(),
    ))
}

fn document(
    subject: Subject,
    name: String,
    manifests: &[(PackageId, Manifest)],
    suppliers: &BTreeMap<String, Supplier>,
    attestations: &BTreeMap<usize, sbom_core::Attestation>,
    created: i64,
    version: Option<u64>,
) -> Document {
    let graph = DepGraph::of(manifests.iter().map(|(id, m)| (id.clone(), m)));
    // Positions first: an edge is an index into the component list, so every
    // component has to have one before any edge can be resolved.
    let index: BTreeMap<&PackageId, usize> =
        manifests.iter().enumerate().map(|(i, (id, _))| (id, i)).collect();
    let components = manifests
        .iter()
        .enumerate()
        .map(|(i, (id, m))| {
            let depends_on: Vec<usize> = graph
                .edges(id)
                .iter()
                .filter_map(|d| index.get(d).copied())
                .collect::<BTreeSet<usize>>()
                .into_iter()
                .collect();
            let supplier = suppliers.get(&m.signature.public_key.to_ascii_lowercase());
            Component {
                name: m.package.name.clone(),
                subpkg: m.package.subpkg.clone(),
                version: m.package.version.clone(),
                release: m.package.release,
                arch: m.package.arch.clone(),
                payload_sha256: m.payload.sha256.clone(),
                payload_size: m.payload.size,
                license: m.license.spdx.clone(),
                description: m.meta.description.clone(),
                homepage: m.meta.homepage.clone(),
                signer: m.signature.public_key.to_ascii_lowercase(),
                supplier: supplier.map(|s| s.url.clone()),
                supplier_name: supplier.and_then(|s| s.name.clone()),
                attestation: attestations.get(&i).cloned(),
                depends_on,
            }
        })
        .collect();
    let mut doc = Document {
        subject,
        name,
        created,
        tool: Tool { name: "pkg".into(), version: version_stamp::VERSION.to_string() },
        generation: Generation::FromManifests,
        version,
        author: None,
        title: None,
        release: None,
        supplier: None,
        components,
    };
    doc.canonicalize();
    doc
}

/// A repo as a document credits it: its public URL, and its publisher's name when it gives one.
#[derive(Debug, Clone)]
struct Supplier {
    url: String,
    name: Option<String>,
}

/// Each signing key a configured url repo's pinned root chain enrolled, to
/// that repo's public URL (a domain the repo holds, where a name is only a
/// claim) and its `supplier` name. Offline on purpose, so a report never
/// touches the network. A local path repo has no such identity, and a chain
/// that cannot be read is a warning: its packages say NOASSERTION rather than
/// the document failing. `published` warns about a repo credited by its fetch
/// URL, which for a compose is often a mirror no outside reader can resolve.
fn suppliers(ctx: &Ctx, published: bool) -> BTreeMap<String, Supplier> {
    let mut repos: Vec<&crate::common::repos::RepoConfig> =
        ctx.configured.iter().filter(|r| r.enabled).collect();
    // The highest priority repo is the one a key is credited to.
    repos.sort_by_key(|r| std::cmp::Reverse(r.priority));
    let mut out = BTreeMap::new();
    for cfg in repos {
        let (Some(url), Some(anchor), Some(public)) = (&cfg.url, &cfg.tuf_root, cfg.public_url()) else {
            continue;
        };
        match crate::common::chain_keys::pinned_targets_keys(&cfg.name, url, anchor) {
            Ok(keys) => {
                if published && cfg.canonical_url.is_none() {
                    crate::common::progress::eprint_line(format_args!(
                        "warning: sbom: {} sets no canonical_url; its packages are credited to {url}",
                        cfg.name
                    ));
                }
                let credit = Supplier { url: public.to_string(), name: cfg.supplier.clone() };
                for k in keys {
                    out.entry(k).or_insert_with(|| credit.clone());
                }
            }
            Err(e) => crate::common::progress::eprint_line(format_args!(
                "warning: sbom: no supplier for {}'s packages: {e}",
                cfg.name
            )),
        }
    }
    out
}

/// Records fetched at once by `--provenance`.
const ATTEST_THREADS: usize = 8;

/// Each component's verified record, by position. A component whose record
/// will not fetch or verify is left out and counted, never fatal: the
/// document is still true without it, only less specific.
pub(crate) fn attestations(
    ctx: &Ctx,
    manifests: &[(PackageId, Manifest)],
    enabled: bool,
) -> BTreeMap<usize, sbom_core::Attestation> {
    let mut out = BTreeMap::new();
    if !enabled {
        return out;
    }
    // Each record is a few small round trips, so the wall clock is latency;
    // the fetcher is thread-local and cache writes rename into place.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let threads = ATTEST_THREADS.min(manifests.len()).max(1);
    let found: Vec<(usize, Result<sbom_core::Attestation, Error>)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((_, m)) = manifests.get(i) else { break };
                        mine.push((i, crate::cmd::provenance::attest(ctx, m)));
                    }
                    mine
                })
            })
            .collect();
        let mut all: Vec<_> =
            workers.into_iter().flat_map(|w| w.join().expect("attest worker panicked")).collect();
        all.sort_by_key(|(i, _)| *i);
        all
    });
    let mut missed = 0usize;
    for (i, r) in found {
        match r {
            Ok(a) => {
                out.insert(i, a);
            }
            Err(e) => {
                missed += 1;
                let m = &manifests[i].1;
                verbose::log(
                    1,
                    format!("sbom: no provenance for {}/{}: {e}", m.package.name, m.package.subpkg),
                );
            }
        }
    }
    if missed > 0 {
        crate::common::progress::eprint_line(format_args!(
            "warning: sbom: {missed} of {} component(s) have no verified provenance record \
             (-v names them)",
            manifests.len()
        ));
    }
    out
}

fn parse_formats(specs: &[String]) -> Result<Vec<Format>, Error> {
    let mut out: Vec<Format> = Vec::new();
    for s in specs {
        let f = Format::parse(s).ok_or_else(|| {
            Error::Sbom(format!("unknown SBOM format '{s}'; known: spdx, cyclonedx"))
        })?;
        if !out.contains(&f) {
            out.push(f);
        }
    }
    if out.is_empty() {
        out.push(Format::Spdx);
    }
    out.sort();
    Ok(out)
}

/// Where a document lands.
///
/// Beside the artifact, carrying the artifact's whole name: `disk.img`
/// becomes `disk.img.spdx.json`, so the pair stays together under a glob and
/// nothing is ambiguous about which image a document describes. A single
/// format written to an explicit path is taken literally -- the operator
/// named the file they wanted.
fn sidecar_path(base: &Path, format: Format, append_extension: bool) -> PathBuf {
    if !append_extension {
        return base.to_path_buf();
    }
    beside(base, format.extension())
}

fn beside(artifact: &Path, suffix: &str) -> PathBuf {
    let mut name = artifact.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{suffix}"));
    artifact.with_file_name(name)
}

fn write_document(path: &Path, body: &str) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::Io { path: parent.to_path_buf(), source: e })?;
        }
    }
    std::fs::write(path, body).map_err(|e| Error::Io { path: path.to_path_buf(), source: e })
}

/// The document, and its detached signature when there is a key: the paths written.
fn write_signed(
    path: &Path,
    format: Format,
    doc: &Document,
    key: Option<&pkg_sign::PrivateKey>,
) -> Result<Vec<PathBuf>, Error> {
    let body = format.render(doc);
    write_document(path, &body)?;
    let mut written = vec![path.to_path_buf()];
    if let Some(key) = key {
        let sig = signature_path(path);
        write_document(&sig, &sbom_core::sign(format, body.as_bytes(), key))?;
        written.push(sig);
    }
    Ok(written)
}

/// The document as an OCI 1.1 referrer of the image, where scanners and
/// `oras discover` look; with a key, its DSSE envelope as a referrer of that,
/// so a tool reading the SBOM is handed the SBOM and not an envelope.
fn attach_to_image(
    layout: &Path,
    format: Format,
    doc: &Document,
    key: Option<&pkg_sign::PrivateKey>,
) -> Result<(), Error> {
    let oci = |e: compose_oci::Error| Error::Sbom(format!("attach to {}: {e}", layout.display()));
    let body = format.render(doc);
    let image = compose_oci::image_manifest(layout).map_err(oci)?;
    let ty = format.payload_type();
    let sbom = compose_oci::attach_referrer(layout, &image, ty, ty, body.as_bytes()).map_err(oci)?;
    if let Some(key) = key {
        let env = sbom_core::envelope(format, body.as_bytes(), key);
        let dsse = sbom_core::DSSE_MEDIA_TYPE;
        compose_oci::attach_referrer(layout, &sbom, dsse, dsse, env.as_bytes()).map_err(oci)?;
    }
    Ok(())
}

fn signature_path(document: &Path) -> PathBuf {
    let mut name = document.as_os_str().to_os_string();
    name.push(".sig");
    PathBuf::from(name)
}

fn verify(ctx: &Ctx, path: &Path, trust_keys: &[String]) -> Result<(), Error> {
    let trusted = trust_keys
        .iter()
        .map(|k| {
            pkg_sign::decode_pubkey(k)
                .map_err(|e| Error::InvalidArg(format!("--trust-key {k}: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let sig_path = signature_path(path);
    let body = std::fs::read(path).map_err(|e| Error::Io { path: path.to_path_buf(), source: e })?;
    let sidecar = std::fs::read_to_string(&sig_path)
        .map_err(|e| Error::Io { path: sig_path.clone(), source: e })?;
    let key = sbom_core::verify(&body, &sidecar, &trusted)
        .map_err(|e| Error::Sbom(format!("{}: {e}", path.display())))?;
    let hex = pkg_sign::encode_pubkey(&key);
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "document": path.display().to_string(),
            "signature": sig_path.display().to_string(),
            "public_key": hex,
        });
        println!("{}", serde_json::to_string_pretty(&v).expect("json"));
    } else {
        println!("signature valid: {} (pubkey {hex})", path.display());
    }
    Ok(())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_format_list_defaults_to_spdx_and_deduplicates() {
        assert_eq!(parse_formats(&[]).unwrap(), [Format::Spdx]);
        assert_eq!(
            parse_formats(&["cdx".into(), "cyclonedx".into()]).unwrap(),
            [Format::CycloneDx]
        );
        assert_eq!(
            parse_formats(&["cyclonedx".into(), "spdx".into()]).unwrap(),
            [Format::Spdx, Format::CycloneDx]
        );
    }

    #[test]
    fn an_unknown_format_names_the_known_ones() {
        let e = parse_formats(&["swid".into()]).unwrap_err().to_string();
        assert!(e.contains("swid"), "{e}");
        assert!(e.contains("spdx, cyclonedx"), "{e}");
    }

    #[test]
    fn a_sidecar_keeps_the_artifact_name_whole() {
        let p = sidecar_path(Path::new("/out/disk.img"), Format::Spdx, true);
        assert_eq!(p, Path::new("/out/disk.img.spdx.json"));
        let c = sidecar_path(Path::new("/out/disk.img"), Format::CycloneDx, true);
        assert_eq!(c, Path::new("/out/disk.img.cdx.json"));
        // A named output for one format is taken literally.
        assert_eq!(
            sidecar_path(Path::new("/tmp/x.json"), Format::Spdx, false),
            Path::new("/tmp/x.json")
        );
    }
}
