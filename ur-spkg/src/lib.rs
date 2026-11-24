// SPDX-License-Identifier: GPL-3.0-or-later
//! Narrow, fail-closed bridge from signed Ur build results to signed .spkg v1.
//! Ur's native manifest, payload and signature handling are reused unchanged.
use anyhow::{Context, Result, ensure};
use pkg_format::{Capability, Manifest};
use spkg::{Control, Dep, KeyPair, Limits, Policy, Reader, Writer};
use std::{collections::{BTreeMap, BTreeSet}, fs::{self, File}, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

pub struct Input<'a> {
    pub manifest: &'a Path,
    pub payload: &'a Path,
}

fn unpack_manifest(input: &Input<'_>, trusted: &pkg_sign::PublicKey) -> Result<Manifest> {
    ensure!(fs::metadata(input.manifest)?.len() <= 64 << 20, "Ur manifest exceeds size limit");
    let m = pkg_format::parse(&fs::read(input.manifest)?)?;
    let sig = pkg_sign::Signature::from_hex(&m.signature.value)?;
    pkg_sign::verify(trusted, &m, &sig).context("verify trusted Ur build signature")?;
    ensure!(m.payload.algorithm == "tar.zst", "unsupported Ur payload algorithm");
    Ok(m)
}

fn dep(cap: &Capability, expr: &str) -> Result<Dep> {
    ensure!(cap.namespace.as_str() == "package", "unmapped {} capability {}", cap.namespace, cap.name);
    let name = cap.name.replace('/', ":");
    let expr = expr.trim();
    if expr.is_empty() || expr == "*" {
        return Ok(name.parse()?);
    }
    let (operator, version) = [">=", "<=", "=", ">", "<"].into_iter()
        .find_map(|op| expr.strip_prefix(op).map(|v| (op, v.trim())))
        .with_context(|| format!("unsupported constraint {expr:?} for {cap}"))?;
    Ok(format!("{name} ({operator} {version})").parse()?)
}

fn control(m: &Manifest, target: &str, built_by: &str) -> Result<Control> {
    let p = &m.package;
    ensure!(m.drops.sysusers.is_empty() && m.drops.tmpfiles.is_empty() && m.drops.preset.is_empty(),
        "Ur declarative-drop metadata must be migrated before export");
    let mut requires = m.deps.requires.iter().map(|(c, e)| dep(c, e)).collect::<Result<Vec<_>>>()?;
    if p.subpkg != "license" {
        let license: Dep = format!("{}:license (= {}-{})", p.name, p.version, p.release).parse()?;
        for old in requires.iter().filter(|d| d.name == p.name && d.subpackage.as_deref() == Some("license")) {
            ensure!(old.constraint.is_none() || *old == license, "license dependency conflicts with exact build version");
        }
        requires.retain(|d| d.name != p.name || d.subpackage.as_deref() != Some("license"));
        requires.push(license);
    }
    let provides = m.deps.provides.iter().map(|(c, a)| {
        ensure!(a.abi.is_none(), "unmapped ABI metadata for {c}");
        dep(c, "")
    }).collect::<Result<Vec<_>>>()?;
    let conflicts = m.deps.conflicts.iter().map(|(c, e)| dep(c, e)).collect::<Result<Vec<_>>>()?;
    let one_line = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let control = Control {
        name: p.name.clone(), subpackage: p.subpkg.clone(), version: p.version.clone(),
        release: p.release, arch: p.arch.clone(), target: target.into(),
        requires, provides, conflicts, multi_install: m.multi_installable.enabled,
        license: m.license.spdx.clone(), built_by: built_by.into(),
        description: one_line(&m.meta.description), homepage: one_line(&m.meta.homepage),
        summary: one_line(&m.meta.summary), ..Control::default()
    };
    control.validate()?;
    Ok(control)
}

fn payload_trees(m: &Manifest, data: &Path, root: &Path, license_root: &Path) -> Result<(Writer, Option<Writer>)> {
    ensure!(fs::metadata(data)?.len() == m.payload.size, "Ur payload size mismatch");
    let old = format!("usr/share/pkg-licenses/{}", m.package.name);
    let new = format!("usr/share/package-licenses/{}", m.package.name);
    let mut owners = BTreeMap::new();
    let mut license_owners = BTreeMap::new();
    for entry in &m.files {
        use pkg_format::FileEntry::*;
        let path = entry.path().strip_prefix('/').context("Ur path not absolute")?;
        let (uid, gid) = match entry {
            Regular(e) => (e.uid, e.gid), Symlink(e) => (e.uid, e.gid), Directory(e) => (e.uid, e.gid),
        };
        if let Some(rest) = path.strip_prefix(&old).filter(|r| r.is_empty() || r.starts_with('/')) {
            ensure!(matches!(m.package.subpkg.as_str(), "data" | "rustlib"), "unexpected Ur license anchor {}", m.package.subpkg);
            ensure!(!matches!(entry, Symlink(_)), "license texts must not be symlinks");
            license_owners.insert(format!("{new}{rest}"), (uid, gid));
        } else if path == "usr/share/pkg-licenses" && matches!(entry, Directory(_)) {
            continue;
        } else {
            ensure!(path != "usr/share/pkg-licenses" && !path.starts_with("usr/share/pkg-licenses/"), "unsupported Ur license path /{path}");
            ensure!(path != "usr/share/package-licenses" && !path.starts_with("usr/share/package-licenses/"), "payload claims the destination license namespace");
            owners.insert(path.to_owned(), (uid, gid));
        }
    }
    pkg_payload::open(File::open(data)?, m).extract_to_with(root, pkg_payload::Fsync::Skip)
        .context("validate and extract Ur payload")?;
    let licenses = if license_owners.is_empty() {
        None
    } else {
        let new_parent = license_root.join("usr/share/package-licenses");
        fs::create_dir_all(&new_parent)?;
        for dir in ["usr", "usr/share", "usr/share/package-licenses"] {
            fs::set_permissions(license_root.join(dir), fs::Permissions::from_mode(0o755))?;
        }
        fs::rename(root.join(&old), license_root.join(&new)).context("split and relocate native Ur license tree")?;
        fs::remove_dir(root.join("usr/share/pkg-licenses")).context("remove empty native license namespace")?;
        Some(Writer::new().with_owner(move |path| license_owners.get(path).copied().unwrap_or((0, 0))))
    };
    Ok((Writer::new().with_owner(move |path| owners.get(path).copied().unwrap_or((0, 0))), licenses))
}

/// Export one same-build package set. Output must not exist; the result becomes
/// visible only after every input and every signed v1 archive verifies.
/// `built_by` must come from the build's input/provenance record, not its output.
pub fn export(inputs: &[Input<'_>], trusted: &pkg_sign::PublicKey, signing: &KeyPair,
              target: &str, built_by: &str, output: &Path) -> Result<Vec<PathBuf>> {
    ensure!(built_by.len() == 64 && built_by.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "expected a lowercase SHA-256 build-input hash");
    let manifests = inputs.iter().map(|i| unpack_manifest(i, trusted)).collect::<Result<Vec<_>>>()?;
    let first = manifests.first().context("empty package set")?;
    let p = &first.package;
    let mut names = BTreeSet::new();
    for m in &manifests {
        let q = &m.package;
        ensure!((&q.name, &q.version, q.release) == (&p.name, &p.version, p.release), "mixed Ur builds in export set");
        ensure!(names.insert(q.subpkg.as_str()), "duplicate subpackage {}", q.subpkg);
        ensure!(m.license.spdx == first.license.spdx, "mixed license expressions need explicit coverage mapping");
    }
    ensure!(!names.contains("license"), "input 'license' subpackage collides with generated package");
    let controls = manifests.iter().map(|m| control(m, target, built_by)).collect::<Result<Vec<_>>>()?;
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let temp = tempfile::tempdir_in(parent)?;
    let ready = temp.path().join("ready");
    fs::create_dir(&ready)?;
    let mut verify = Policy::default();
    verify.keys.add_public(&signing.public_line())?;
    let mut result = Vec::new();
    let mut emit = |writer: Writer, control: &Control, root: &Path| -> Result<()> {
        let unsigned = temp.path().join("unsigned");
        writer.build(control, root, &unsigned)?;
        let filename = control.file_name();
        let signed = ready.join(&filename);
        spkg::sign_archive(&unsigned, &signed, signing)?;
        fs::remove_file(unsigned)?;
        Reader::open(&signed, &Limits::default(), &verify)?;
        result.push(output.join(filename));
        Ok(())
    };
    let mut license_emitted = false;
    for (idx, ((input, manifest), control)) in inputs.iter().zip(&manifests).zip(&controls).enumerate() {
        let root = temp.path().join(format!("payload-{idx}"));
        let license_root = temp.path().join(format!("license-{idx}"));
        let (writer, license) = payload_trees(manifest, input.payload, &root, &license_root)?;
        emit(writer, control, &root)?;
        if let Some(writer) = license {
            ensure!(!license_emitted, "more than one Ur license anchor");
            let license = Control {
                name: control.name.clone(), subpackage: "license".into(), version: control.version.clone(),
                release: control.release, arch: control.arch.clone(), target: control.target.clone(),
                license: control.license.clone(), built_by: control.built_by.clone(),
                description: format!("License texts for {}", control.name), ..Control::default()
            };
            emit(writer, &license, &license_root)?;
            license_emitted = true;
        }
    }
    ensure!(license_emitted, "Ur build lacks a populated license anchor");
    // No preexisting output directory may be clobbered, including an empty one.
    rustix::fs::renameat_with(rustix::fs::CWD, &ready, rustix::fs::CWD, output,
                            rustix::fs::RenameFlags::NOREPLACE)
        .with_context(|| format!("publish local export at {}", output.display()))?;
    result.sort();
    Ok(result)
}
