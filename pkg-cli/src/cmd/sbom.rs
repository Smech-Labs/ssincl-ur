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
    let formats = parse_formats(&args.format)?;
    let doc = installed_document(ctx, &args.name)?;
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
                write_document(&path, &f.render(&doc))?;
                if !ctx.json {
                    println!("{}", path.display());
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
fn installed_document(ctx: &Ctx, name: &Option<String>) -> Result<Document, Error> {
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let manifests: Vec<(PackageId, Manifest)> = state
        .list()
        .map(|(id, m)| (PackageId::new(id.name.clone(), id.subpkg.clone()), m.clone()))
        .collect();
    let graph = DepGraph::of(manifests.iter().map(|(id, m)| (id.clone(), m)));
    let mut doc = document(
        Subject::InstalledSystem,
        name.clone().unwrap_or_else(|| "installed-system".to_string()),
        &manifests,
        Some(&graph),
        // A report of a live system legitimately says "now" -- but a build
        // that pins the epoch gets what it pinned, so a composed root's own
        // `pkg sbom` can still reproduce.
        sbom_core::source_date_epoch().unwrap_or_else(now),
    );
    doc.canonicalize();
    Ok(doc)
}

/// The closure's manifests, pulled out before the backend consumes it.
///
/// Split from [`emit`] because `compose_core::compose` takes the closure by
/// value and the sidecar must only be written once the artifact exists: a
/// document describing something that was never produced is worse than no
/// document. So the facts are collected first and rendered after.
pub fn collect_closure(
    closure: &pkg_resolve::Closure,
    repo_idx: &pkg_resolve::RepoIndex,
) -> Result<Vec<(PackageId, Manifest)>, Error> {
    let by_nvr: BTreeMap<(String, String, String, u32), &Manifest> = repo_idx
        .manifests()
        .map(|m| {
            (
                (
                    m.package.name.clone(),
                    m.package.subpkg.clone(),
                    m.package.version.clone(),
                    m.package.release,
                ),
                m,
            )
        })
        .collect();
    let mut out: Vec<(PackageId, Manifest)> = Vec::with_capacity(closure.install.len());
    for s in &closure.install {
        let key = (s.id.name.clone(), s.id.subpkg.clone(), s.version.clone(), s.release);
        match by_nvr.get(&key) {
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

/// Write the sidecars for a composed artifact.
pub fn emit(
    ctx: &Ctx,
    formats: &[String],
    kind: &str,
    artifact: &Path,
    manifests: &[(PackageId, Manifest)],
) -> Result<(), Error> {
    if formats.is_empty() {
        return Ok(());
    }
    let formats = parse_formats(formats)?;
    let graph = DepGraph::of(manifests.iter().map(|(id, m)| (id.clone(), m)));
    let name = artifact
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| artifact.display().to_string());
    let mut doc = document(
        Subject::Composition { kind: kind.to_string() },
        name,
        manifests,
        Some(&graph),
        // A document shipping alongside an artifact has to reproduce with it,
        // so there is no wall-clock fallback: an unset SOURCE_DATE_EPOCH
        // means the epoch, as it does for every other timestamp a compose
        // pins.
        sbom_core::source_date_epoch().unwrap_or(0),
    );
    doc.canonicalize();
    verbose::log(1, format!("sbom: {} component(s)", doc.components.len()));
    for f in &formats {
        let path = sidecar_path(artifact, *f, true);
        write_document(&path, &f.render(&doc))?;
        if !ctx.json {
            println!("  sbom: {}", path.display());
        }
    }
    Ok(())
}

/// The licence report beside a composed artifact.
///
/// Beside the SBOM rather than inside it: the SBOM states every declared
/// expression exactly, in a format an auditor's tooling already reads, and
/// bending it to also carry per-file scanner evidence would be bending a
/// standard to hold something it does not model. Two documents, each saying
/// one thing well.
pub fn emit_licenses(
    ctx: &Ctx,
    wanted: bool,
    kind: &str,
    artifact: &Path,
    manifests: &[(PackageId, Manifest)],
) -> Result<(), Error> {
    if !wanted {
        return Ok(());
    }
    let name = artifact
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| artifact.display().to_string());
    let body = crate::cmd::license::composition_report(kind, &name, manifests);
    let mut path = artifact.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    path.push(".licenses.json");
    let path = artifact.with_file_name(path);
    write_document(&path, &body)?;
    if !ctx.json {
        println!("  licenses: {}", path.display());
    }
    Ok(())
}

/// A device target publishes no file, so there is nowhere beside it to put a
/// sidecar. Refused early, before a multi-minute compose, rather than
/// discovered at the end.
pub fn refuse_device_target(formats: &[String], licenses: bool) -> Result<(), Error> {
    if formats.is_empty() && !licenses {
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
    graph: Option<&DepGraph>,
    created: i64,
) -> Document {
    // Positions first: an edge is an index into the component list, so every
    // component has to have one before any edge can be resolved.
    let index: BTreeMap<&PackageId, usize> =
        manifests.iter().enumerate().map(|(i, (id, _))| (id, i)).collect();
    let components = manifests
        .iter()
        .map(|(id, m)| {
            let depends_on: Vec<usize> = match graph {
                Some(g) => g
                    .edges(id)
                    .iter()
                    .filter_map(|d| index.get(d).copied())
                    .collect::<BTreeSet<usize>>()
                    .into_iter()
                    .collect(),
                None => Vec::new(),
            };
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
                depends_on,
            }
        })
        .collect();
    Document {
        subject,
        name,
        created,
        tool: Tool { name: "pkg".into(), version: version_stamp::VERSION.to_string() },
        generation: Generation::FromManifests,
        components,
    }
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
    let mut name = base.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{}", format.extension()));
    base.with_file_name(name)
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
