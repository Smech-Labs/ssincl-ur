use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use pkg_format::Manifest;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::error::ExtractFailure;

type Extracted = (InstalledPackage, u64, Vec<(PathBuf, u32)>);

/// Request to populate a sysroot tree from a stage repo.
///
/// The stage repo's layout is the one the dispatcher's
/// `FilesystemPublisher` writes: content-addressed payloads under
/// `<root>/data/<sha[0:2]>/<sha[2:4]>/<sha>` and name-addressed
/// manifests at `<root>/pkgs/<n>/<subpkg>/<v>/<r>/<arch>/pkg-meta`.
#[derive(Debug)]
pub struct AssembleRequest<'a> {
    /// Stage repos to search, in priority order. Each install name
    /// is looked up in `stage_repos[0]` first; if not found, fall
    /// through to the next. This lets a caller compose a sysroot
    /// from multiple repos -- the canonical case is `[stage-dev,
    /// stage0]`: the dev registry's own builds (e.g., `filesystem
    /// 0.1.0`) win over the bootstrap-assets seed (`filesystem
    /// 3.18` from Fedora), while every other tool (`make`, `gcc`,
    /// `coreutils`, ...) falls through to stage0.
    pub stage_repos: &'a [&'a Path],
    /// Packages to install: `"name/subpkg"` as given, or a bare `"name"`
    /// expanded by `context`. Version selection is the pin when given,
    /// else the highest N-V-R in the owning repo.
    pub install: &'a [String],
    /// What a bare name in `install` is for, which decides its subpackages.
    pub context: crate::Context,
    /// Named-pointer version pins, keyed by package name (a pin binds
    /// every subpackage of that name to one `(version, release)`). A
    /// name present here is resolved to *exactly* that N-V-R -- a repo
    /// holding only some other N-V-R is treated as not having the
    /// package (fall through the chain), and a pin matched nowhere is a
    /// hard `PackageNotFound`. A name absent here keeps the legacy
    /// max-over-available behaviour. This is the build-time realisation
    /// of the named-pointer rule in `docs/design/downgrades.md` /
    /// `docs/design/closure-resolution.md`: a superseded higher N-V-R
    /// left on disk is never silently chosen over the named one.
    pub pins: &'a std::collections::BTreeMap<String, (String, u32)>,
    /// Soft-pin mode. When `false` (closure/scratch default), a pin matched
    /// nowhere is a hard `PackageNotFound` -- the named build is required.
    /// When `true` (canonical registry builds), a pin matched nowhere falls
    /// back to max-over-available, so a bootstrap dep whose registry N-V-R
    /// is not built yet still resolves from the prior stage at its own
    /// N-V-R. When the named build IS present it is selected over any
    /// higher one in both modes -- the bug fix holds either way.
    pub soft_pins: bool,
    /// Target directory for the assembled sysroot. Created if
    /// absent; pre-existing files are preserved (the user is
    /// responsible for clearing the dir if they want a clean
    /// rebuild).
    pub sysroot: &'a Path,
}

/// One package successfully extracted into the sysroot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub file_count: usize,
    /// SHA-256 (hex) of the payload extracted into the sysroot -- the
    /// content key under `data/`. The replay key for buildroot
    /// attestation: two builds of the same N-V-R with different content
    /// carry different `payload_sha256`, so a name/N-V-R list cannot
    /// stand in for it.
    pub payload_sha256: String,
    /// SHA-256 (hex) of the source `pkg-meta` bytes this package resolved
    /// from. Pins the input's signed metadata, not just its payload bytes.
    pub manifest_sha256: String,
    /// Root of the stage repo in `AssembleRequest.stage_repos` this
    /// package actually resolved from (first repo in the priority
    /// chain that owned it). Callers map this back to a repo name.
    pub origin: PathBuf,
}

#[derive(Debug, Default)]
pub struct AssembleSummary {
    pub installed: Vec<InstalledPackage>,
    pub bytes_extracted: u64,
}

/// Walk a stage repo, find each named package, and extract its
/// payload into `sysroot` via `pkg_payload`'s verifying reader.
///
/// The reader verifies every file's sha256 against the manifest's
/// `[[files]]` entries before committing the file to its final
/// path (per pkg-payload's tmp+rename protocol), and refuses to
/// follow symlinks during extraction. A failure mid-way leaves
/// already-installed packages in place -- caller should treat the
/// partial sysroot as untrusted.
pub fn assemble(req: &AssembleRequest<'_>) -> Result<AssembleSummary, Error> {
    let (summary, pending) = assemble_deferred_dir_chmod(req)?;
    apply_dir_chmod_pass(&pending, req.sysroot)?;
    Ok(summary)
}

/// Like [`assemble`], but returns the pending dir chmods so a later pass can still write into 0555 dirs.
pub fn assemble_deferred_dir_chmod(
    req: &AssembleRequest<'_>,
) -> Result<(AssembleSummary, Vec<(PathBuf, u32)>), Error> {
    if req.stage_repos.is_empty() {
        return Err(Error::NoStageRepos);
    }
    for repo in req.stage_repos {
        if !repo.is_dir() {
            return Err(Error::NotADirectory((*repo).to_path_buf()));
        }
        // An absent `pkgs/` is treated the same as an empty one: the
        // repo contributes no manifests and resolution falls through
        // to the next repo (or to PackageNotFound). Only a `pkgs`
        // entry that exists but is not a directory is malformed.
        let pkgs = repo.join("pkgs");
        if pkgs.exists() && !pkgs.is_dir() {
            return Err(Error::NotADirectory(pkgs));
        }
    }
    fs::create_dir_all(req.sysroot)?;

    let mut owners = std::collections::HashMap::new();
    let resolved = install_specs(req)?
        .iter()
        .map(|spec| resolve_one(spec, req.stage_repos, req.pins, req.soft_pins, &mut owners))
        .collect::<Result<Vec<_>, _>>()?;
    refuse_path_conflicts(&resolved)?;

    // Leaf files are disjoint (checked above) but parent dirs are shared;
    // pkg-payload tolerates the EEXIST race.
    let workers = worker_count();
    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Extracted>> = Mutex::new(Vec::with_capacity(resolved.len()));
    let first_err: Mutex<Option<Error>> = Mutex::new(None);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if first_err.lock().unwrap().is_some() {
                    return;
                }
                let i = next_idx.fetch_add(1, Ordering::Relaxed);
                if i >= resolved.len() {
                    return;
                }
                match extract_one(&resolved[i], req.sysroot) {
                    Ok(r) => results.lock().unwrap().push(r),
                    Err(e) => {
                        let mut slot = first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(e);
                        }
                    }
                }
            });
        }
    });

    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }

    let mut summary = AssembleSummary::default();
    let mut pending_chmods: Vec<(PathBuf, u32)> = Vec::new();
    let mut results = results.into_inner().unwrap();
    // Consumers read `installed` positionally (abi_floor_for, rust_toolchain_version): sort it.
    results.sort_by(|a, b| installed_order(&a.0).cmp(&installed_order(&b.0)));
    for (pkg, size, pending) in results {
        summary.bytes_extracted += size;
        summary.installed.push(pkg);
        pending_chmods.extend(pending);
    }
    // pending_chmods inherits the canonical order above; the last chmod of a co-owned dir sticks.
    Ok((summary, pending_chmods))
}

/// Canonical order for an assembled package: the identity tuple, which
/// is unique within one install set (the chain resolves a name to a
/// single N-V-R before extraction).
fn installed_order(p: &InstalledPackage) -> (&str, &str, &str, u32, &str) {
    (
        &p.name,
        &p.subpkg,
        &p.version,
        p.release,
        &p.arch,
    )
}

/// `req.install` with every bare name expanded by `req.context`. A bare name
/// no repo carries is an error, as an explicit spec's would be.
fn install_specs(req: &AssembleRequest<'_>) -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for entry in req.install {
        let specs = crate::expand(
            std::slice::from_ref(entry),
            req.context,
            req.stage_repos,
            req.pins,
            req.soft_pins,
        )?;
        if specs.is_empty() {
            return Err(empty_expansion(req, entry)?);
        }
        for s in specs {
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
    Ok(out)
}

/// Why a bare name expanded to nothing: carried, but `req.context` keeps
/// none of its subpackages; pinned at a build no repo carries; or carried
/// by no repo at all.
fn empty_expansion(req: &AssembleRequest<'_>, name: &str) -> Result<Error, Error> {
    let pin = req.pins.get(name);
    if let Some(owner) = crate::layout::owner(req.stage_repos, name, pin, req.soft_pins)? {
        let has = crate::subpackages_of(owner.repo, name, Some(&owner.build))?;
        return Ok(Error::PackageNotFound {
            name: name.into(),
            subpkg: format!("any {:?} subpackage; its build there has only: {}", req.context, has.join(", ")),
            root: owner.repo.to_path_buf(),
        });
    }
    let searched: Vec<String> = req.stage_repos.iter().map(|r| r.display().to_string()).collect();
    let subpkg = match pin {
        Some((v, r)) => format!("any {:?} subpackage at its pin {v}-{r}", req.context),
        None => format!("any {:?} subpackage", req.context),
    };
    Ok(Error::PackageNotFound { name: name.into(), subpkg, root: PathBuf::from(searched.join(", ")) })
}

/// One install spec resolved to its manifest, before anything is written.
struct Resolved<'a> {
    repo: &'a Path,
    manifest_path: PathBuf,
    manifest: Manifest,
    manifest_sha256: String,
}

impl Resolved<'_> {
    fn id(&self) -> String {
        let p = &self.manifest.package;
        format!("{}/{} {}-{}", p.name, p.subpkg, p.version, p.release)
    }
}

/// What a path holds, for comparing two packages' claims on it.
#[derive(PartialEq, Eq)]
enum Claim<'m> {
    File { sha256: &'m str, mode: u32 },
    Link(&'m str),
    Dir,
}

/// Two packages may share a path only with identical content (then order
/// cannot matter) or as directories (their mode is settled by the
/// canonical-order chmod pass). A path one package ships as a file or
/// symlink cannot hold another package's entries either: extraction either
/// refuses to write through it or keeps a directory in its place, by order.
fn refuse_path_conflicts(resolved: &[Resolved<'_>]) -> Result<(), Error> {
    use pkg_format::FileEntry;
    let mut seen: std::collections::HashMap<&str, (Claim<'_>, usize)> = std::collections::HashMap::new();
    for (i, r) in resolved.iter().enumerate() {
        for f in &r.manifest.files {
            let claim = match f {
                FileEntry::Regular(x) => Claim::File { sha256: &x.sha256, mode: x.mode },
                FileEntry::Symlink(x) => Claim::Link(&x.target),
                FileEntry::Directory(_) => Claim::Dir,
            };
            match seen.get(f.path()) {
                None => {
                    seen.insert(f.path(), (claim, i));
                }
                Some((prior, _)) if *prior == claim => {}
                Some((_, j)) => {
                    return Err(Error::PathConflict {
                        path: f.path().to_string(),
                        first: resolved[*j].id(),
                        second: r.id(),
                    });
                }
            }
        }
    }
    for (i, r) in resolved.iter().enumerate() {
        for f in &r.manifest.files {
            let mut p = f.path();
            while let Some((parent, _)) = p.rsplit_once('/') {
                if parent.is_empty() {
                    break;
                }
                if let Some((claim, j)) = seen.get(parent)
                    && *j != i
                    && *claim != Claim::Dir
                {
                    return Err(Error::PathConflict {
                        path: parent.to_string(),
                        first: resolved[*j].id(),
                        second: format!("{} (as the parent of {})", r.id(), f.path()),
                    });
                }
                p = parent;
            }
        }
    }
    Ok(())
}

fn resolve_one<'a>(
    spec: &str,
    stage_repos: &'a [&'a Path],
    pins: &std::collections::BTreeMap<String, (String, u32)>,
    soft: bool,
    owners: &mut std::collections::HashMap<String, OwnerPick<'a>>,
) -> Result<Resolved<'a>, Error> {
    // Bare names were expanded by context before this point.
    let (name, subpkg) = crate::layout::split_spec(spec)?;
    // Ownership is per name, so decide it once for all of its subpkgs.
    let pick = match owners.get(name) {
        Some(pick) => pick.clone(),
        None => {
            let pick = owner_pick(stage_repos, name, pins.get(name), soft)?;
            owners.insert(name.to_string(), pick.clone());
            pick
        }
    };
    let (resolved_repo, manifest_path) = manifest_in(stage_repos, pick, name, subpkg)?;
    let (manifest, manifest_sha256) = load_manifest(&manifest_path)?;
    if manifest.package.name != name || manifest.package.subpkg != subpkg {
        return Err(Error::ManifestMismatch {
            path: manifest_path,
            expected: format!("{name}/{subpkg}"),
            found: format!("{}/{}", manifest.package.name, manifest.package.subpkg),
        });
    }
    Ok(Resolved {
        repo: resolved_repo,
        manifest_path,
        manifest,
        manifest_sha256,
    })
}

fn extract_one(r: &Resolved<'_>, sysroot: &Path) -> Result<Extracted, Error> {
    let Resolved { repo: resolved_repo, manifest_path, manifest, manifest_sha256 } = r;
    let resolved_repo = *resolved_repo;
    let payload = repo_layout::data_path(resolved_repo, &manifest.payload.sha256)
        .map_err(|e| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("manifest at {}: {e}", manifest_path.display()),
            ))
        })?;
    let pending = extract(manifest, &payload, sysroot)?;
    let pkg = InstalledPackage {
        name: manifest.package.name.clone(),
        subpkg: manifest.package.subpkg.clone(),
        version: manifest.package.version.clone(),
        release: manifest.package.release,
        arch: manifest.package.arch.clone(),
        file_count: manifest.files.len(),
        payload_sha256: manifest.payload.sha256.clone(),
        manifest_sha256: manifest_sha256.clone(),
        origin: resolved_repo.to_path_buf(),
    };
    Ok((pkg, manifest.payload.size, pending))
}

// Default 4: saturates decompression without thrashing one disk with small writes.
fn worker_count() -> usize {
    parse_workers(std::env::var("UR_SYSROOT_EXTRACT_THREADS").ok().as_deref())
}

fn parse_workers(v: Option<&str>) -> usize {
    v.and_then(|v| v.parse::<usize>().ok()).map_or(4, |n| n.max(1))
}

/// Apply a list of `(dir, mode)` pairs accumulated across one or
/// more [`assemble_deferred_dir_chmod`] calls. Wraps
/// `pkg_payload::apply_pending_dir_chmods` so callers don't need
/// to depend on pkg-payload directly; uses `sysroot` to enrich
/// the typed error if a chmod fails.
pub fn apply_dir_chmod_pass(
    pending: &[(PathBuf, u32)],
    sysroot: &Path,
) -> Result<(), Error> {
    pkg_payload::apply_pending_dir_chmods(pending).map_err(|e| Error::ChmodPass {
        sysroot: sysroot.to_path_buf(),
        source: e,
    })
}

/// The owning repo of a name, and the pin assembly applies inside it: the
/// caller's pin when the owner carries it, none for an unpinned name or a
/// soft fallback (newest of each subpkg).
type OwnerPick<'a> = Option<(&'a Path, Option<(String, u32)>)>;

fn owner_pick<'a>(
    stage_repos: &'a [&'a Path],
    name: &str,
    pin: Option<&(String, u32)>,
    soft: bool,
) -> Result<OwnerPick<'a>, Error> {
    Ok(crate::layout::owner(stage_repos, name, pin, soft)?.map(|o| {
        let effective = pin.filter(|p| **p == o.build).cloned();
        (o.repo, effective)
    }))
}

/// Name-level shadowing: the first repo carrying `name` owns every subpkg of it.
#[cfg(test)]
fn resolve_manifest<'a>(
    stage_repos: &'a [&'a Path],
    name: &str,
    subpkg: &str,
    pin: Option<&(String, u32)>,
    soft: bool,
) -> Result<(&'a Path, PathBuf), Error> {
    manifest_in(stage_repos, owner_pick(stage_repos, name, pin, soft)?, name, subpkg)
}

fn manifest_in<'a>(
    stage_repos: &[&Path],
    pick: OwnerPick<'a>,
    name: &str,
    subpkg: &str,
) -> Result<(&'a Path, PathBuf), Error> {
    let Some((owner, effective_pin)) = pick else {
        let searched: Vec<String> = stage_repos.iter().map(|r| r.display().to_string()).collect();
        return Err(Error::PackageNotFound {
            name: name.into(),
            subpkg: subpkg.into(),
            root: PathBuf::from(searched.join(", ")),
        });
    };
    // Only the owning repo is consulted. A subpkg it does not carry is a hard
    // miss, NOT a reason to drop to a lower repo -- that is the shadowing.
    find_manifest(&owner.join("pkgs"), name, subpkg, effective_pin.as_ref()).map(|p| (owner, p))
}

/// Highest N-V-R then arch under `pkgs/<n>/<subpkg>/`, restricted to `pin` when given.
fn find_manifest(
    pkgs_dir: &Path,
    name: &str,
    subpkg: &str,
    pin: Option<&(String, u32)>,
) -> Result<PathBuf, Error> {
    let not_found = || Error::PackageNotFound {
        name: name.into(),
        subpkg: subpkg.into(),
        root: pkgs_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| pkgs_dir.to_path_buf()),
    };
    // Logical subpkg names map to disk through the path encoding (`@` and friends).
    let pkg_dir = pkgs_dir
        .join(name)
        .join(repo_layout::encode_subpkg_path(subpkg));
    if !pkg_dir.is_dir() {
        return Err(not_found());
    }
    let mut candidates = crate::layout::leaf_builds(&pkg_dir)?;
    if let Some(pin) = pin {
        candidates.retain(|b| b.is(pin));
        // A pin matched nowhere in this repo reads as absent, like a missing pkg dir.
        if candidates.is_empty() {
            return Err(not_found());
        }
    }
    candidates
        .into_iter()
        .max_by(crate::layout::build_cmp)
        .map(|b| b.pkg_meta)
        .ok_or_else(|| Error::PackageDirEmpty {
            name: name.into(),
            subpkg: subpkg.into(),
            dir: pkg_dir,
        })
}

fn load_manifest(path: &Path) -> Result<(Manifest, String), Error> {
    let bytes = fs::read(path).map_err(|e| Error::Read {
        path: path.to_path_buf(),
        source: e,
    })?;
    let manifest = pkg_format::parse(&bytes).map_err(|e| Error::Parse {
        path: path.to_path_buf(),
        source: e,
    })?;
    Ok((manifest, hex::encode(Sha256::digest(&bytes))))
}

fn extract(
    manifest: &Manifest,
    payload: &Path,
    sysroot: &Path,
) -> Result<Vec<(PathBuf, u32)>, Error> {
    if !payload.is_file() {
        return Err(Error::PayloadMissing {
            path: payload.to_path_buf(),
        });
    }
    let f = File::open(payload).map_err(|e| Error::Read {
        path: payload.to_path_buf(),
        source: e,
    })?;
    pkg_payload::open(f, manifest)
        // A build sysroot is ephemeral scratch -- skip per-file fsync;
        // it dominated assembly wall time on the wholesale floor (XFS
        // journal flush per file across hundreds of thousands of files).
        // KeepDir: this is a merge of many packages over a floor that may
        // not share our usrmerge model (the Fedora stage0 seed ships
        // /usr/lib64 as a real dir, our `filesystem` declares it a symlink
        // into lib) -- keep the directory, drop the redundant compat link.
        .extract_to_deferred_dir_chmod(
            sysroot,
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::KeepDir,
        )
        .map_err(|e| {
            Error::Extract(Box::new(ExtractFailure {
                name: manifest.package.name.clone(),
                subpkg: manifest.package.subpkg.clone(),
                version: manifest.package.version.clone(),
                release: manifest.package.release,
                arch: manifest.package.arch.clone(),
                sysroot: sysroot.to_path_buf(),
                source: e,
            }))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved_with(name: &str, files: Vec<pkg_format::FileEntry>) -> Resolved<'static> {
        use pkg_format::*;
        Resolved {
            repo: Path::new("/r"),
            manifest_path: PathBuf::from("/r/m"),
            manifest: Manifest {
                meta: Default::default(),
                package: PackageHeader {
                    name: name.into(),
                    subpkg: "bin".into(),
                    version: "1".into(),
                    release: 1,
                    arch: "x86_64".into(),
                },
                payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "0".repeat(64), size: 0 },
                deps: Deps::default(),
                multi_installable: MultiInstallable::default(),
                drops: Drops::default(),
                license: License { spdx: "MIT".into(), files: vec![] },
                files,
                signature: Signature {
                    algorithm: "ed25519".into(),
                    public_key: "0".repeat(64),
                    value: "0".repeat(128),
                },
            },
            manifest_sha256: String::new(),
        }
    }

    fn file(path: &str, sha: &str) -> pkg_format::FileEntry {
        pkg_format::FileEntry::Regular(pkg_format::RegularFile {
            path: path.into(),
            mode: 0o755,
            sha256: sha.into(),
            ..Default::default()
        })
    }

    fn dir(path: &str, mode: u32) -> pkg_format::FileEntry {
        pkg_format::FileEntry::Directory(pkg_format::DirectoryEntry { path: path.into(), mode, uid: 0, gid: 0 })
    }

    fn carries(repo: &Path, name: &str, pin: Option<&(String, u32)>) -> bool {
        crate::layout::NameIndex::load(repo, name).unwrap().select(pin).is_some()
    }

    /// `(version, release, arch)` of a `<version>/<release>/<arch>/pkg-meta` path under `pkg_dir`.
    fn fields(meta: &Path, pkg_dir: &Path) -> (String, u64, String) {
        let c: Vec<String> = meta
            .strip_prefix(pkg_dir)
            .unwrap()
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        (c[0].clone(), c[1].parse().unwrap(), c[2].clone())
    }

    #[test]
    fn a_bare_install_name_expands_by_the_requests_context() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        for sub in ["bin", "lib", "dev"] {
            let meta = repo_layout::pkgs_path(&repo, "zlib", sub, "1.3", 1, "x86_64").unwrap();
            fs::create_dir_all(meta.parent().unwrap()).unwrap();
            fs::write(&meta, b"x").unwrap();
        }
        let repos: Vec<&Path> = vec![repo.as_path()];
        let pins = std::collections::BTreeMap::new();
        let install = vec!["zlib".to_string(), "zlib/dev".to_string()];
        let req = |context| AssembleRequest {
            stage_repos: &repos,
            install: &install,
            context,
            pins: &pins,
            soft_pins: false,
            sysroot: tmp.path(),
        };
        assert_eq!(install_specs(&req(crate::Context::Host)).unwrap(), ["zlib/bin", "zlib/lib", "zlib/dev"]);
        assert_eq!(install_specs(&req(crate::Context::Build)).unwrap(), ["zlib/bin", "zlib/dev", "zlib/lib"]);

        let absent = vec!["nope".to_string()];
        let err = install_specs(&AssembleRequest { install: &absent, ..req(crate::Context::Host) }).unwrap_err();
        assert!(matches!(err, Error::PackageNotFound { ref name, .. } if name == "nope"), "{err:?}");
    }


    #[test]
    fn an_empty_expansion_says_why() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let meta = repo_layout::pkgs_path(&repo, "hdrs", "dev", "1.0", 1, "x86_64").unwrap();
        fs::create_dir_all(meta.parent().unwrap()).unwrap();
        fs::write(&meta, b"x").unwrap();
        let repos: Vec<&Path> = vec![repo.as_path()];
        let mut pins = std::collections::BTreeMap::new();
        pins.insert("hdrs".to_string(), ("1.2".to_string(), 3));
        let msg = |name: &str, pins: &std::collections::BTreeMap<String, (String, u32)>| {
            let install = vec![name.to_string()];
            install_specs(&AssembleRequest {
                stage_repos: &repos,
                install: &install,
                context: crate::Context::Host,
                pins,
                soft_pins: false,
                sysroot: tmp.path(),
            })
            .unwrap_err()
            .to_string()
        };
        let none = std::collections::BTreeMap::new();
        assert_eq!(
            msg("hdrs", &none),
            format!("package hdrs (subpkg any Host subpackage; its build there has only: dev) not found in stage repo {}", repo.display())
        );
        assert_eq!(
            msg("hdrs", &pins),
            format!("package hdrs (subpkg any Host subpackage at its pin 1.2-3) not found in stage repo {}", repo.display())
        );
        assert_eq!(
            msg("ghost", &none),
            format!("package ghost (subpkg any Host subpackage) not found in stage repo {}", repo.display())
        );
    }
    #[test]
    fn a_path_shipped_twice_with_different_bytes_is_refused() {
        let set = [
            resolved_with("tar", vec![dir("/usr", 0o755), file("/usr/libexec/rmt", "aa")]),
            resolved_with("cpio", vec![dir("/usr", 0o755), file("/usr/libexec/rmt", "bb")]),
        ];
        match refuse_path_conflicts(&set) {
            Err(Error::PathConflict { path, first, second }) => {
                assert_eq!(path, "/usr/libexec/rmt");
                assert!(first.starts_with("tar/bin") && second.starts_with("cpio/bin"), "{first} {second}");
            }
            other => panic!("expected PathConflict, got {other:?}"),
        }
    }

    #[test]
    fn identical_files_and_shared_directories_are_allowed() {
        let set = [
            resolved_with("a", vec![dir("/usr", 0o755), file("/usr/share/x", "aa")]),
            resolved_with("b", vec![dir("/usr", 0o555), file("/usr/share/x", "aa")]),
        ];
        assert!(refuse_path_conflicts(&set).is_ok());
    }

    #[test]
    fn a_file_against_a_directory_or_a_differing_link_is_refused() {
        let link = |t: &str| pkg_format::FileEntry::Symlink(pkg_format::SymlinkEntry {
            path: "/usr/lib/x".into(),
            target: t.into(),
            uid: 0,
            gid: 0,
        });
        let set = [resolved_with("a", vec![file("/opt/x", "aa")]), resolved_with("b", vec![dir("/opt/x", 0o755)])];
        assert!(matches!(refuse_path_conflicts(&set), Err(Error::PathConflict { .. })));
        let set = [resolved_with("a", vec![link("x.1")]), resolved_with("b", vec![link("x.2")])];
        assert!(matches!(refuse_path_conflicts(&set), Err(Error::PathConflict { .. })));
        let set = [resolved_with("a", vec![link("x.1")]), resolved_with("b", vec![link("x.1")])];
        assert!(refuse_path_conflicts(&set).is_ok());
    }


    #[test]
    fn an_entry_beneath_another_packages_link_or_file_is_refused() {
        let link = |p: &str, t: &str| pkg_format::FileEntry::Symlink(pkg_format::SymlinkEntry {
            path: p.into(),
            target: t.into(),
            uid: 0,
            gid: 0,
        });
        let set = [
            resolved_with("fs", vec![dir("/usr", 0o755), link("/usr/lib64", "lib")]),
            resolved_with("glibc", vec![file("/usr/lib64/libc.so.6", "aa")]),
        ];
        match refuse_path_conflicts(&set) {
            Err(Error::PathConflict { path, first, second }) => {
                assert_eq!(path, "/usr/lib64");
                assert!(first.starts_with("fs/bin"), "{first}");
                assert!(second.starts_with("glibc/bin") && second.contains("/usr/lib64/libc.so.6"), "{second}");
            }
            other => panic!("expected PathConflict, got {other:?}"),
        }
        let set = [resolved_with("a", vec![dir("/opt/x/y", 0o755)]), resolved_with("b", vec![file("/opt/x", "aa")])];
        assert!(matches!(refuse_path_conflicts(&set), Err(Error::PathConflict { ref path, .. }) if path == "/opt/x"));
        let set = [resolved_with("a", vec![link("/x", "y"), file("/x/z", "aa")])];
        assert!(refuse_path_conflicts(&set).is_ok(), "one package against itself is pkg-payload's business");
        let set = [resolved_with("a", vec![dir("/x", 0o755)]), resolved_with("b", vec![file("/x/z", "aa")])];
        assert!(refuse_path_conflicts(&set).is_ok());
    }
    #[test]
    fn find_manifest_returns_pkgnotfound_when_dir_missing() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("pkgs")).unwrap();
        let err = find_manifest(&tmp.path().join("pkgs"), "ghost", "bin", None).unwrap_err();
        assert!(
            matches!(&err, Error::PackageNotFound { name, subpkg, .. }
                if name == "ghost" && subpkg == "bin"),
            "got {err:?}"
        );
    }

    #[test]
    fn find_manifest_returns_dir_empty_when_no_pkg_meta_below() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pkgs/foo/bin");
        fs::create_dir_all(&p).unwrap();
        let err = find_manifest(&tmp.path().join("pkgs"), "foo", "bin", None).unwrap_err();
        assert!(
            matches!(&err, Error::PackageDirEmpty { name, subpkg, .. }
                if name == "foo" && subpkg == "bin"),
            "got {err:?}"
        );
    }

    #[test]
    fn find_manifest_picks_newest_release_not_oldest() {
        // Same version, two releases on disk. The newer (release 2)
        // must win so a superseded stale release-1 build is ignored.
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        for rel in ["1", "2"] {
            let d = pkgs.join("m4/lang/bg/1.4.19").join(rel).join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let got = find_manifest(&pkgs, "m4", "lang/bg", None).unwrap();
        assert_eq!(
            got,
            pkgs.join("m4/lang/bg/1.4.19/2/x86_64/pkg-meta"),
            "expected release 2, got {got:?}"
        );
    }

    #[test]
    fn find_manifest_release_compare_is_numeric_not_lexical() {
        // The libxcrypt case: same version, releases 7..11. A raw path
        // sort makes "9" the max ("9" > "11" lexically) and picks the
        // stale lower release; release 11 must win numerically.
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        for rel in ["7", "8", "9", "10", "11"] {
            let d = pkgs.join("libxcrypt/lib/4.5.2").join(rel).join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let got = find_manifest(&pkgs, "libxcrypt", "lib", None).unwrap();
        assert_eq!(
            got,
            pkgs.join("libxcrypt/lib/4.5.2/11/x86_64/pkg-meta"),
            "expected release 11 (numeric max), got {got:?}"
        );
    }

    #[test]
    fn find_manifest_version_compare_is_numeric_across_two_versions() {
        // util-linux carried 2.41.4 and 2.42.1; the higher version wins,
        // and the .9 vs .10 component must compare numerically.
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        for (ver, rel) in [("2.41.4", "6"), ("2.42.1", "3"), ("2.42.9", "1"), ("2.42.10", "1")] {
            let d = pkgs.join("util-linux/bin").join(ver).join(rel).join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let got = find_manifest(&pkgs, "util-linux", "bin", None).unwrap();
        assert_eq!(
            got,
            pkgs.join("util-linux/bin/2.42.10/1/x86_64/pkg-meta"),
            "expected 2.42.10 (numeric version max), got {got:?}"
        );
    }

    #[test]
    fn find_manifest_prerelease_sorts_below_its_release() {
        // 1.0~rc1 is a pre-release of 1.0 and must NOT be picked over it.
        // A local tuple split ranked the "0~rc1" text token above the
        // numeric 1.0, selecting the rc; vercmp gets it right.
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        for ver in ["1.0~rc1", "1.0"] {
            let d = pkgs.join("z/bin").join(ver).join("1").join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let got = find_manifest(&pkgs, "z", "bin", None).unwrap();
        assert_eq!(
            got,
            pkgs.join("z/bin/1.0/1/x86_64/pkg-meta"),
            "expected final 1.0 over pre-release 1.0~rc1, got {got:?}"
        );
    }

    #[test]
    fn find_manifest_pin_selects_named_over_higher() {
        // The openssl incident: 3.5.6 and a superseded-but-higher 4.0.1
        // coexist on disk. Unpinned, max picks 4.0.1; pinned to 3.5.6 the
        // named pointer wins and the higher build is ignored.
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        for ver in ["3.5.6", "4.0.1"] {
            let d = pkgs.join("openssl/lib").join(ver).join("14").join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let unpinned = find_manifest(&pkgs, "openssl", "lib", None).unwrap();
        assert_eq!(unpinned, pkgs.join("openssl/lib/4.0.1/14/x86_64/pkg-meta"));

        let pin = ("3.5.6".to_string(), 14u32);
        let got = find_manifest(&pkgs, "openssl", "lib", Some(&pin)).unwrap();
        assert_eq!(
            got,
            pkgs.join("openssl/lib/3.5.6/14/x86_64/pkg-meta"),
            "pin must select the named 3.5.6, not the higher 4.0.1, got {got:?}"
        );
    }

    #[test]
    fn find_manifest_pin_miss_is_package_not_found() {
        // A pin matched by no on-disk build reads as absent (so the caller
        // falls through the priority chain), not as "pick something else".
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        let d = pkgs.join("openssl/lib/4.0.1/1/x86_64");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("pkg-meta"), b"x").unwrap();

        let pin = ("3.5.6".to_string(), 14u32);
        let err = find_manifest(&pkgs, "openssl", "lib", Some(&pin)).unwrap_err();
        assert!(
            matches!(&err, Error::PackageNotFound { name, .. } if name == "openssl"),
            "pin miss must be PackageNotFound (chain fall-through), got {err:?}"
        );
    }

    #[test]
    fn resolve_manifest_soft_pin_falls_back_when_named_absent() {
        // Canonical/bootstrap mode: the named 3.5.6 is not on disk (only a
        // prior-stage 4.0.1). Hard pin -> PackageNotFound; soft pin -> the
        // 4.0.1 fallback (max), so a bootstrap prior-stage dep still resolves.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let d = repo.join("pkgs/openssl/lib/4.0.1/1/x86_64");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("pkg-meta"), b"x").unwrap();
        let chain: Vec<&Path> = vec![repo];
        let pin = ("3.5.6".to_string(), 14u32);

        let hard = resolve_manifest(&chain, "openssl", "lib", Some(&pin), false);
        assert!(
            matches!(hard, Err(Error::PackageNotFound { .. })),
            "hard pin miss must not resolve, got {hard:?}"
        );
        let (_, soft) = resolve_manifest(&chain, "openssl", "lib", Some(&pin), true).unwrap();
        assert_eq!(soft, repo.join("pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta"));
    }

    #[test]
    fn resolve_manifest_soft_pin_still_prefers_named_when_present() {
        // Soft mode never lets a higher build shadow a present named one:
        // with both 3.5.6 and 4.0.1 on disk, the pin still selects 3.5.6.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        for ver in ["3.5.6", "4.0.1"] {
            let d = repo.join("pkgs/openssl/lib").join(ver).join("14/x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let chain: Vec<&Path> = vec![repo];
        let pin = ("3.5.6".to_string(), 14u32);
        let (_, got) = resolve_manifest(&chain, "openssl", "lib", Some(&pin), true).unwrap();
        assert_eq!(got, repo.join("pkgs/openssl/lib/3.5.6/14/x86_64/pkg-meta"));
    }

    #[test]
    fn package_not_found_names_every_searched_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir_all(a.join("pkgs")).unwrap();
        fs::create_dir_all(b.join("pkgs")).unwrap();
        let chain: Vec<&Path> = vec![&a, &b];
        let err = resolve_manifest(&chain, "ghost", "bin", None, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(&a.display().to_string()), "{msg}");
        assert!(msg.contains(&b.display().to_string()), "{msg}");
        assert!(!msg.contains("<none>"), "{msg}");
    }

    #[test]
    fn find_manifest_pin_release_distinguishes_same_version() {
        // Same version, two releases; the pin names one exactly. Release is
        // part of the named pointer, so 3.5.6-11 and 3.5.6-14 are distinct.
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        for rel in ["11", "14"] {
            let d = pkgs.join("openssl/lib/3.5.6").join(rel).join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        let pin = ("3.5.6".to_string(), 11u32);
        let got = find_manifest(&pkgs, "openssl", "lib", Some(&pin)).unwrap();
        assert_eq!(got, pkgs.join("openssl/lib/3.5.6/11/x86_64/pkg-meta"));
    }

    #[test]
    fn non_numeric_release_dir_is_skipped_by_selection_and_ownership_alike() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let pkgs = repo.join("pkgs");
        for (ver, rel) in [("1.0", "1"), ("2.0", "abc")] {
            let d = pkgs.join("x/bin").join(ver).join(rel).join("x86_64");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("pkg-meta"), b"x").unwrap();
        }
        fs::write(pkgs.join("x/README"), b"stray").unwrap();
        fs::write(pkgs.join("x/bin/README"), b"stray").unwrap();
        fs::write(pkgs.join("x/bin/1.0/README"), b"stray").unwrap();
        fs::write(pkgs.join("x/bin/1.0/1/README"), b"stray").unwrap();
        fs::create_dir_all(pkgs.join("x/bin/1.0/1/noarch")).unwrap();

        let got = find_manifest(&pkgs, "x", "bin", None).unwrap();
        assert_eq!(got, pkgs.join("x/bin/1.0/1/x86_64/pkg-meta"));
        assert!(carries(repo, "x", Some(&("1.0".to_string(), 1))));
        assert!(!carries(repo, "x", Some(&("2.0".to_string(), 0))));
        let pin = ("2.0".to_string(), 0u32);
        assert!(matches!(
            find_manifest(&pkgs, "x", "bin", Some(&pin)),
            Err(Error::PackageNotFound { .. })
        ));
    }

    #[test]
    fn find_manifest_reports_an_unreadable_package_dir_as_read_error() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        fs::create_dir_all(&pkgs).unwrap();
        let err = crate::layout::leaf_builds(&pkgs.join("absent")).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "got {err:?}");
    }

    #[test]
    fn an_arch_dir_without_pkg_meta_holds_no_build() {
        let tmp = tempfile::tempdir().unwrap();
        let leaf = tmp.path().join("x/bin");
        fs::create_dir_all(leaf.join("1.0/1/x86_64")).unwrap();
        fs::create_dir_all(leaf.join("1.0/1/aarch64")).unwrap();
        fs::write(leaf.join("1.0/1/aarch64/pkg-meta"), "").unwrap();
        let builds = crate::layout::leaf_builds(&leaf).unwrap();
        assert_eq!(builds.iter().map(|b| b.arch.as_str()).collect::<Vec<_>>(), ["aarch64"]);
    }

    #[test]
    fn assemble_errors_when_stage_repo_is_not_a_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("notadir");
        fs::write(&f, "").unwrap();
        let sysroot = tmp.path().join("sysroot");
        let install = vec!["x".to_string()];
        let f_ref: &Path = &f;
        let pins = std::collections::BTreeMap::new();
        let req = AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[f_ref],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        };
        let err = assemble(&req).unwrap_err();
        assert!(matches!(err, Error::NotADirectory(_)));
    }

    #[test]
    fn assemble_with_an_empty_repo_chain_is_no_stage_repos() {
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroot");
        let install = vec!["x".to_string()];
        let pins = std::collections::BTreeMap::new();
        let err = assemble(&AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        })
        .unwrap_err();
        assert!(matches!(err, Error::NoStageRepos), "got {err:?}");
        assert_eq!(err.to_string(), "no stage repos given");
        assert!(!sysroot.exists());
    }

    #[test]
    fn one_missing_package_among_many_fails_the_whole_assemble() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sysroot = tmp.path().join("sysroot");
        let good = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
        for n in good {
            seed_one_file_repo(&repo, n, &format!("/usr/bin/{n}"), n.as_bytes());
        }
        let mut install: Vec<String> = good.iter().map(|n| n.to_string()).collect();
        install.insert(3, "ghost".to_string());
        let repo_ref: &Path = &repo;
        let pins = std::collections::BTreeMap::new();
        let err = assemble(&AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[repo_ref],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        })
        .unwrap_err();
        assert!(
            matches!(&err, Error::PackageNotFound { name, .. } if name == "ghost"),
            "got {err:?}"
        );
    }

    #[test]
    fn assemble_treats_absent_pkgs_dir_as_empty() {
        // A stage repo with no pkgs/ contributes no manifests, exactly
        // like an empty pkgs/ dir: resolution falls through to
        // PackageNotFound.
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroot");
        let install = vec!["x".to_string()];
        let pins = std::collections::BTreeMap::new();
        let req = AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[tmp.path()],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        };
        let err = assemble(&req).unwrap_err();
        assert!(matches!(err, Error::PackageNotFound { .. }));
    }

    #[test]
    fn assemble_errors_when_pkgs_is_not_a_directory() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("pkgs"), b"not a dir").unwrap();
        let sysroot = tmp.path().join("sysroot");
        let install = vec!["x".to_string()];
        let pins = std::collections::BTreeMap::new();
        let req = AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[tmp.path()],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        };
        let err = assemble(&req).unwrap_err();
        assert!(matches!(err, Error::NotADirectory(_)));
    }

    // ---- end-to-end extraction over a real payload ----

    use pkg_format::{
        Deps, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature,
    };
    use sha2::{Digest, Sha256};

    fn sha_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// Build a one-file `<name>/bin` stage repo under `root` and return the
    /// payload byte length so the caller can assert `bytes_extracted`.
    fn seed_one_file_repo(root: &Path, name: &str, file_path: &str, content: &[u8]) -> u64 {
        let mut manifest = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: "1.0.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: Default::default(),
                provides: Default::default(),
                conflicts: Default::default(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![FileEntry::Regular(RegularFile {
                path: file_path.into(),
                mode: 0o644,
                sha256: sha_hex(content),
                size: content.len() as u64,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };

        let staging = root.join("staging");
        let rel = file_path.trim_start_matches('/');
        let p = staging.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();

        let mut payload = Vec::new();
        pkg_payload::write_payload(&staging, &manifest, &mut payload).unwrap();
        manifest.payload.size = payload.len() as u64;
        manifest.payload.sha256 = sha_hex(&payload);

        let blob = repo_layout::data_path(root, &manifest.payload.sha256).unwrap();
        fs::create_dir_all(blob.parent().unwrap()).unwrap();
        fs::write(&blob, &payload).unwrap();

        let meta_dir = root
            .join("pkgs")
            .join(name)
            .join(repo_layout::encode_subpkg_path("bin"))
            .join("1.0.0/1/x86_64");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::write(meta_dir.join("pkg-meta"), pkg_format::write(&manifest)).unwrap();

        payload.len() as u64
    }

    /// As [`seed_one_file_repo`], plus a declared directory carrying a
    /// mode -- which is what puts an entry in the deferred-chmod list.
    /// The one-file fixture declares no directory at all, so a pending
    /// list built from it is empty and pins nothing.
    fn seed_dir_repo(root: &Path, name: &str, mode: u32) {
        let dir_path = format!("/usr/share/{name}");
        let file_path = format!("{dir_path}/data");
        let content = name.as_bytes();
        let mut manifest = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: "1.0.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: Default::default(),
                provides: Default::default(),
                conflicts: Default::default(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![
                FileEntry::Directory(pkg_format::DirectoryEntry {
                    path: dir_path.clone(),
                    mode,
                    uid: 0,
                    gid: 0,
                }),
                FileEntry::Regular(RegularFile {
                    path: file_path.clone(),
                    mode: 0o644,
                    sha256: sha_hex(content),
                    size: content.len() as u64,
                    uid: 0,
                    gid: 0,
                    build_id: None,
                }),
            ],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };

        let staging = root.join("staging");
        let p = staging.join(file_path.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();

        let mut payload = Vec::new();
        pkg_payload::write_payload(&staging, &manifest, &mut payload).unwrap();
        manifest.payload.size = payload.len() as u64;
        manifest.payload.sha256 = sha_hex(&payload);

        let blob = repo_layout::data_path(root, &manifest.payload.sha256).unwrap();
        fs::create_dir_all(blob.parent().unwrap()).unwrap();
        fs::write(&blob, &payload).unwrap();

        let meta_dir = root
            .join("pkgs")
            .join(name)
            .join(repo_layout::encode_subpkg_path("bin"))
            .join("1.0.0/1/x86_64");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::write(meta_dir.join("pkg-meta"), pkg_format::write(&manifest)).unwrap();
    }


    #[test]
    fn an_empty_name_dir_does_not_shadow_a_lower_repo() {
        // Expansion already looked past `hi`; assembly owned the name on the
        // bare dir and failed PackageDirEmpty for the spec expand returned.
        let tmp = tempfile::tempdir().unwrap();
        let hi = tmp.path().join("hi");
        let lo = tmp.path().join("lo");
        fs::create_dir_all(hi.join("pkgs/foo/bin")).unwrap();
        seed_one_file_repo(&lo, "foo", "/usr/bin/foo", b"foo");
        let chain: Vec<&Path> = vec![&hi, &lo];
        let install = vec!["foo".to_string()];
        let pins = std::collections::BTreeMap::new();
        let summary = assemble(&AssembleRequest {
            context: crate::Context::Host,
            stage_repos: &chain,
            install: &install,
            sysroot: &tmp.path().join("sysroot"),
            pins: &pins,
            soft_pins: false,
        })
        .unwrap();
        assert_eq!(summary.installed.len(), 1);
        assert_eq!(summary.installed[0].origin, lo);
        assert_eq!(crate::expand(&install, crate::Context::Host, &chain, &pins, false).unwrap(), ["foo/bin"]);
    }

    #[test]
    fn a_leading_zero_release_dir_is_one_build_to_both_walkers() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        let d = pkgs.join("foo/bin/1.0/01/x86_64");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("pkg-meta"), b"x").unwrap();
        let pin = ("1.0".to_string(), 1u32);
        assert_eq!(find_manifest(&pkgs, "foo", "bin", Some(&pin)).unwrap(), d.join("pkg-meta"));
        assert_eq!(crate::subpackages_of(tmp.path(), "foo", Some(&pin)).unwrap(), ["bin"]);
    }

    /// A `<name>/bin 1.0.0-1` package shipping `files` (path, bytes) and
    /// `links` (path, target), with its payload in `root`'s data store.
    fn seed_pkg(root: &Path, name: &str, files: &[(&str, &[u8])], links: &[(&str, &str)]) {
        let staging = root.join(format!("staging-{name}"));
        let mut entries = Vec::new();
        for (path, content) in files {
            let p = staging.join(path.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, content).unwrap();
            entries.push(FileEntry::Regular(RegularFile {
                path: (*path).into(),
                mode: 0o644,
                sha256: sha_hex(content),
                size: content.len() as u64,
                ..Default::default()
            }));
        }
        for (path, target) in links {
            entries.push(FileEntry::Symlink(pkg_format::SymlinkEntry {
                path: (*path).into(),
                target: (*target).into(),
                uid: 0,
                gid: 0,
            }));
        }
        let mut manifest = resolved_with(name, entries).manifest;
        manifest.package.version = "1.0.0".into();
        let mut payload = Vec::new();
        fs::create_dir_all(&staging).unwrap();
        pkg_payload::write_payload(&staging, &manifest, &mut payload).unwrap();
        manifest.payload.size = payload.len() as u64;
        manifest.payload.sha256 = sha_hex(&payload);
        let blob = repo_layout::data_path(root, &manifest.payload.sha256).unwrap();
        fs::create_dir_all(blob.parent().unwrap()).unwrap();
        fs::write(&blob, &payload).unwrap();
        let meta = repo_layout::pkgs_path(root, name, "bin", "1.0.0", 1, "x86_64").unwrap();
        fs::create_dir_all(meta.parent().unwrap()).unwrap();
        fs::write(meta, pkg_format::write(&manifest)).unwrap();
    }

    fn assemble_names(repo: &Path, sysroot: &Path, names: &[&str]) -> Result<AssembleSummary, Error> {
        let install: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let pins = std::collections::BTreeMap::new();
        assemble(&AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[repo],
            install: &install,
            sysroot,
            pins: &pins,
            soft_pins: false,
        })
    }

    #[test]
    fn assemble_refuses_a_path_conflict_before_extracting_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sysroot = tmp.path().join("sysroot");
        seed_pkg(&repo, "tar", &[("/usr/libexec/rmt", b"tar"), ("/usr/bin/tar", b"tar")], &[]);
        seed_pkg(&repo, "cpio", &[("/usr/libexec/rmt", b"cpio"), ("/usr/bin/cpio", b"cpio")], &[]);
        seed_pkg(&repo, "alpha", &[("/usr/bin/alpha", b"alpha")], &[]);
        let err = assemble_names(&repo, &sysroot, &["alpha", "cpio", "tar"]).unwrap_err();
        match &err {
            Error::PathConflict { path, first, second } => {
                assert_eq!(path, "/usr/libexec/rmt");
                assert!(first.starts_with("cpio/bin") && second.starts_with("tar/bin"), "{first} {second}");
            }
            other => panic!("expected PathConflict, got {other:?}"),
        }
        for f in ["usr/libexec/rmt", "usr/bin/tar", "usr/bin/cpio", "usr/bin/alpha"] {
            assert!(!sysroot.join(f).exists(), "{f} extracted before the refusal");
        }
    }

    #[test]
    fn assemble_refuses_a_file_beneath_another_packages_compat_link() {
        // Ur's filesystem ships /usr/lib64 -> lib. With a package installing
        // beneath it, worker order decided between an extract error and a
        // real /usr/lib64 directory with the link dropped.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sysroot = tmp.path().join("sysroot");
        seed_pkg(&repo, "filesystem", &[], &[("/usr/lib64", "lib")]);
        seed_pkg(&repo, "glibc", &[("/usr/lib64/libc.so.6", b"libc")], &[]);
        let err = assemble_names(&repo, &sysroot, &["glibc", "filesystem"]).unwrap_err();
        assert!(
            matches!(&err, Error::PathConflict { path, first, second }
                if path == "/usr/lib64" && first.starts_with("filesystem/bin") && second.starts_with("glibc/bin")),
            "got {err:?}"
        );
        assert!(fs::symlink_metadata(sysroot.join("usr/lib64")).is_err());
    }
    #[test]
    fn assemble_extracts_a_real_payload_into_the_sysroot() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        let content = b"#!/bin/sh\necho hi\n";
        let payload_len = seed_one_file_repo(&repo, "demo", "/usr/bin/demo", content);

        let sysroot = tmp.path().join("sysroot");
        let install = vec!["demo".to_string()];
        let repo_ref: &Path = &repo;
        let pins = std::collections::BTreeMap::new();
        let req = AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[repo_ref],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        };
        let summary = assemble(&req).unwrap();

        // The file is actually written: kills the extract -> Ok(vec![..])
        // mutants (which skip the extraction side effect) and the
        // `delete !` on the payload.is_file() guard (which would mis-report
        // a present payload as missing and fail the whole assemble).
        let installed = sysroot.join("usr/bin/demo");
        assert!(installed.is_file(), "payload file must be extracted");
        assert_eq!(fs::read(&installed).unwrap(), content);

        // bytes_extracted accumulates the payload size: kills the
        // += -> -= and += -> *= mutants (0 -= n and 0 *= n are not n).
        assert_eq!(summary.bytes_extracted, payload_len);
        assert!(payload_len > 0);
        assert_eq!(summary.installed.len(), 1);
        assert_eq!(summary.installed[0].name, "demo");
        assert_eq!(summary.installed[0].file_count, 1);
        // The payload + manifest content hashes are surfaced, not dropped:
        // both are valid 64-char sha256 hex, and payload_sha256 matches the
        // blob the manifest points at.
        assert_eq!(summary.installed[0].payload_sha256.len(), 64);
        assert_eq!(summary.installed[0].manifest_sha256.len(), 64);
        let blob = repo_layout::data_path(&repo, &summary.installed[0].payload_sha256).unwrap();
        assert!(blob.is_file(), "payload_sha256 must address the extracted blob");
    }

    fn assemble_one(repo: &Path, sysroot: &Path, spec: &str) -> Result<AssembleSummary, Error> {
        let install = vec![spec.to_string()];
        let pins = std::collections::BTreeMap::new();
        assemble(&AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[repo],
            install: &install,
            sysroot,
            pins: &pins,
            soft_pins: false,
        })
    }

    fn demo_meta(repo: &Path) -> PathBuf {
        repo.join("pkgs/demo/bin/1.0.0/1/x86_64/pkg-meta")
    }

    fn demo_blob(repo: &Path) -> PathBuf {
        let (m, _) = load_manifest(&demo_meta(repo)).unwrap();
        repo_layout::data_path(repo, &m.payload.sha256).unwrap()
    }

    #[test]
    fn a_missing_payload_blob_is_payload_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        seed_one_file_repo(&repo, "demo", "/usr/bin/demo", b"demo");
        let blob = demo_blob(&repo);
        fs::remove_file(&blob).unwrap();
        let err = assemble_one(&repo, &tmp.path().join("sysroot"), "demo").unwrap_err();
        assert!(matches!(&err, Error::PayloadMissing { path } if *path == blob), "got {err:?}");
    }

    #[test]
    fn a_tampered_payload_blob_is_an_extract_error_and_commits_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        seed_one_file_repo(&repo, "demo", "/usr/bin/demo", b"demo");
        let blob = demo_blob(&repo);
        let mut bytes = fs::read(&blob).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        fs::write(&blob, &bytes).unwrap();
        let sysroot = tmp.path().join("sysroot");
        let err = assemble_one(&repo, &sysroot, "demo").unwrap_err();
        assert!(
            matches!(&err, Error::Extract(f) if f.name == "demo" && f.sysroot == sysroot),
            "got {err:?}"
        );
        assert!(!sysroot.join("usr/bin/demo").exists());
    }

    #[test]
    fn a_garbage_pkg_meta_is_a_parse_error() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        seed_one_file_repo(&repo, "demo", "/usr/bin/demo", b"demo");
        fs::write(demo_meta(&repo), b"not [ toml").unwrap();
        let err = assemble_one(&repo, &tmp.path().join("sysroot"), "demo").unwrap_err();
        assert!(matches!(&err, Error::Parse { path, .. } if *path == demo_meta(&repo)), "got {err:?}");
    }

    #[test]
    fn a_non_hex_payload_sha_is_refused_by_the_manifest_parser() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        seed_one_file_repo(&repo, "demo", "/usr/bin/demo", b"demo");
        let (m, _) = load_manifest(&demo_meta(&repo)).unwrap();
        let text = fs::read_to_string(demo_meta(&repo)).unwrap();
        fs::write(demo_meta(&repo), text.replace(&m.payload.sha256, &"zz".repeat(32))).unwrap();
        let err = assemble_one(&repo, &tmp.path().join("sysroot"), "demo").unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "got {err:?}");
    }

    #[test]
    fn install_specs_that_would_leave_pkgs_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        seed_one_file_repo(&repo, "demo", "/usr/bin/demo", b"demo");
        let escape = repo.join("x/bin/1.0.0/1/x86_64");
        fs::create_dir_all(&escape).unwrap();
        fs::copy(repo.join("pkgs/demo/bin/1.0.0/1/x86_64/pkg-meta"), escape.join("pkg-meta"))
            .unwrap();
        let sysroot = tmp.path().join("sysroot");
        for spec in ["../x/bin", "demo/../../x/bin", "/abs/bin", "", "demo/", "./bin", "demo/a//b"] {
            let err = assemble_one(&repo, &sysroot, spec).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidSpec(s) if s == spec),
                "{spec:?}: got {err:?}"
            );
        }
        assert!(!sysroot.join("usr/bin/demo").exists());
    }

    #[test]
    fn a_manifest_declaring_another_package_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("stage");
        seed_one_file_repo(&repo, "demo", "/usr/bin/demo", b"demo");
        let other = repo.join("pkgs/other/bin/1.0.0/1/x86_64");
        fs::create_dir_all(&other).unwrap();
        fs::copy(repo.join("pkgs/demo/bin/1.0.0/1/x86_64/pkg-meta"), other.join("pkg-meta"))
            .unwrap();
        let sysroot = tmp.path().join("sysroot");
        let err = assemble_one(&repo, &sysroot, "other").unwrap_err();
        assert!(
            matches!(&err, Error::ManifestMismatch { expected, found, .. }
                if expected == "other/bin" && found == "demo/bin"),
            "got {err:?}"
        );
        assert!(!sysroot.join("usr/bin/demo").exists());
    }

    #[test]
    fn apply_dir_chmod_pass_actually_applies_modes() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("locked");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // A no-op (apply -> Ok(())) would leave the mode at 0o700.
        apply_dir_chmod_pass(&[(dir.clone(), 0o755)], tmp.path()).unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "pending chmod must reach the directory");
    }

    #[test]
    fn apply_dir_chmod_pass_failure_is_a_chmod_pass_error() {
        let tmp = tempfile::tempdir().unwrap();
        let err = apply_dir_chmod_pass(&[(tmp.path().join("absent"), 0o755)], tmp.path())
            .unwrap_err();
        assert!(
            matches!(&err, Error::ChmodPass { sysroot, .. } if sysroot == tmp.path()),
            "got {err:?}"
        );
        assert!(err.to_string().starts_with("deferred directory chmod pass over "));
    }

    /// The summary must not carry the thread pool's completion order.
    /// Fed in reverse, workers finish roughly in the order they were
    /// dispatched, so a pre-sort summary comes back reversed -- and that
    /// order reaches `abi_floor_for` and `rust_toolchain_version`, both
    /// of which take the first match.
    #[test]
    fn installed_order_is_canonical_not_scheduling_order() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sysroot = tmp.path().join("sysroot");
        let names = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
        for n in names {
            seed_one_file_repo(&repo, n, &format!("/usr/bin/{n}"), n.as_bytes());
        }
        // Reverse of the canonical order.
        let install: Vec<String> = names.iter().rev().map(|n| n.to_string()).collect();
        let repo_ref: &Path = &repo;
        let pins = std::collections::BTreeMap::new();
        let summary = assemble(&AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[repo_ref],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        })
        .unwrap();

        let got: Vec<&str> = summary.installed.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(got, names, "installed must be in canonical order");
    }

    #[test]
    fn pending_chmods_are_ordered_independently_of_scheduling() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sysroot = tmp.path().join("sysroot");
        let names = ["alpha", "bravo", "charlie", "delta"];
        for n in names {
            seed_dir_repo(&repo, n, 0o755);
        }
        let install: Vec<String> = names.iter().rev().map(|n| n.to_string()).collect();
        let repo_ref: &Path = &repo;
        let pins = std::collections::BTreeMap::new();
        let (_summary, pending) = assemble_deferred_dir_chmod(&AssembleRequest {
            context: crate::Context::Build,
            stage_repos: &[repo_ref],
            install: &install,
            sysroot: &sysroot,
            pins: &pins,
            soft_pins: false,
        })
        .unwrap();

        assert_eq!(pending.len(), names.len(), "fixture must produce one chmod per package");
        // Not "sorted by path" -- the guarantee is that the list tracks
        // the canonical package order it was concatenated in, which is
        // what makes the recorded list, and the last-writer-wins outcome
        // for a co-owned directory, the same on every run.
        let got: Vec<String> = pending
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(got, names, "pending chmods must follow canonical package order");
    }

    #[test]
    fn parse_workers_defaults_to_four_and_floors_at_one() {
        assert_eq!(parse_workers(None), 4);
        assert_eq!(parse_workers(Some("0")), 1);
        assert_eq!(parse_workers(Some("1")), 1);
        assert_eq!(parse_workers(Some("8")), 8);
        assert_eq!(parse_workers(Some("garbage")), 4);
        assert_eq!(parse_workers(Some("")), 4);
        assert_eq!(parse_workers(Some("-3")), 4);
    }

    #[test]
    fn worker_count_reads_the_default_when_unset() {
        if std::env::var_os("UR_SYSROOT_EXTRACT_THREADS").is_none() {
            assert_eq!(worker_count(), 4);
        }
    }

    mod selection_props {
        use super::*;
        use proptest::prelude::*;

        fn build() -> impl Strategy<Value = (String, u32, String)> {
            (
                "(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){0,2}(~rc[0-9])?",
                prop_oneof![0u32..30, Just(u32::MAX)],
                prop_oneof![Just("x86_64".to_string()), Just("aarch64".to_string()), Just("noarch".to_string())],
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            #[test]
            fn find_manifest_is_the_cmp_nvr_max_whatever_the_creation_order(
                builds in proptest::collection::btree_set(build(), 1..12),
                seed in any::<u64>(),
            ) {
                let mut order: Vec<_> = builds.into_iter().collect();
                let mut x = seed | 1;
                for i in (1..order.len()).rev() {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    order.swap(i, (x % (i as u64 + 1)) as usize);
                }
                let tmp = tempfile::tempdir().unwrap();
                let pkgs = tmp.path().join("pkgs");
                for (v, r, a) in &order {
                    let d = pkgs.join("p/bin").join(v).join(r.to_string()).join(a);
                    fs::create_dir_all(&d).unwrap();
                    fs::write(d.join("pkg-meta"), b"x").unwrap();
                }
                let want = order
                    .iter()
                    .max_by(|x, y| {
                        pkg_resolve::cmp_nvr(&x.0, u64::from(x.1), &y.0, u64::from(y.1))
                            .then(x.2.cmp(&y.2))
                    })
                    .unwrap();
                let got = find_manifest(&pkgs, "p", "bin", None).unwrap();
                let pkg_dir = pkgs.join("p/bin");
                let (gv, gr, ga) = fields(&got, &pkg_dir);
                prop_assert_eq!(
                    pkg_resolve::cmp_nvr(&gv, gr, &want.0, u64::from(want.1)).then(ga.cmp(&want.2)),
                    std::cmp::Ordering::Equal
                );
                for (v, r, _) in &order {
                    let pin = (v.clone(), *r);
                    prop_assert!(carries(tmp.path(), "p", Some(&pin)));
                    let pinned = find_manifest(&pkgs, "p", "bin", Some(&pin)).unwrap();
                    let (pv, pr, _) = fields(&pinned, &pkg_dir);
                    prop_assert_eq!((&pv, pr), (v, u64::from(*r)));
                }
            }
        }

        const SUBS: [&str; 5] = ["bin", "dev", "lib", "doc", "lang/fr"];
        const VERS: [&str; 4] = ["1.0", "1.0~rc1", "1.10", "2.0"];
        const ARCHES: [&str; 2] = ["x86_64", "noarch"];

        /// (subpkg, version, release, arch) indexes into the tables above.
        type Gen = (usize, usize, u32, usize);

        fn repo_builds() -> impl Strategy<Value = Vec<Gen>> {
            proptest::collection::vec((0..SUBS.len(), 0..VERS.len(), 1u32..4, 0..ARCHES.len()), 0..8)
        }

        fn seed_repo(root: &Path, builds: &[Gen], empty_dir: bool, stray: bool) {
            fs::create_dir_all(root.join("pkgs")).unwrap();
            for &(s, v, r, a) in builds {
                let meta = repo_layout::pkgs_path(root, "p", SUBS[s], VERS[v], u64::from(r), ARCHES[a]).unwrap();
                fs::create_dir_all(meta.parent().unwrap()).unwrap();
                fs::write(&meta, b"x").unwrap();
            }
            if empty_dir {
                fs::create_dir_all(root.join("pkgs/p/bin")).unwrap();
            }
            if stray {
                let d = root.join("pkgs/p/bin/9.0/abc/x86_64");
                fs::create_dir_all(&d).unwrap();
                fs::write(d.join("pkg-meta"), b"x").unwrap();
            }
        }

        fn nvr_cmp(a: &(&str, u32), b: &(&str, u32)) -> std::cmp::Ordering {
            pkg_resolve::cmp_nvr(a.0, u64::from(a.1), b.0, u64::from(b.1))
        }

        /// The owner and build the documented rules give, computed from the
        /// generated builds rather than from the tree on disk.
        fn oracle(repos: &[Vec<Gen>], pin: Option<(&str, u32)>, soft: bool) -> Option<(usize, (&'static str, u32))> {
            let carries = |b: &[Gen], want: (&str, u32)| b.iter().any(|&(_, v, r, _)| (VERS[v], r) == want);
            let newest = |b: &[Gen]| b.iter().map(|&(_, v, r, _)| (VERS[v], r)).max_by(nvr_cmp);
            if let Some(p) = pin {
                if let Some(i) = repos.iter().position(|b| carries(b, p)) {
                    let v = VERS.iter().find(|v| **v == p.0).unwrap();
                    return Some((i, (v, p.1)));
                }
                if !soft {
                    return None;
                }
            }
            repos.iter().enumerate().find_map(|(i, b)| newest(b).map(|n| (i, n)))
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn expand_returns_what_assembly_resolves(
                hi in repo_builds(),
                lo in repo_builds(),
                hi_empty_dir in any::<bool>(),
                hi_stray in any::<bool>(),
                lo_stray in any::<bool>(),
                pin in proptest::option::of((0..VERS.len(), 1u32..4)),
                soft in any::<bool>(),
                host in any::<bool>(),
            ) {
                let tmp = tempfile::tempdir().unwrap();
                let (hi_root, lo_root) = (tmp.path().join("hi"), tmp.path().join("lo"));
                seed_repo(&hi_root, &hi, hi_empty_dir, hi_stray);
                seed_repo(&lo_root, &lo, false, lo_stray);
                let chain: Vec<&Path> = vec![&hi_root, &lo_root];
                let pin = pin.map(|(v, r)| (VERS[v], r));
                let mut pins = std::collections::BTreeMap::new();
                if let Some((v, r)) = pin {
                    pins.insert("p".to_string(), (v.to_string(), r));
                }
                let ctx = if host { crate::Context::Host } else { crate::Context::Build };

                let specs = crate::expand(&["p".to_string()], ctx, &chain, &pins, soft).unwrap();
                let gens = [hi.clone(), lo.clone()];
                let want: std::collections::BTreeSet<String> = match oracle(&gens, pin, soft) {
                    None => Default::default(),
                    Some((i, (v, r))) => gens[i]
                        .iter()
                        .filter(|&&(s, gv, gr, _)| VERS[gv] == v && gr == r && ctx.keeps(SUBS[s]))
                        .map(|&(s, ..)| format!("p/{}", SUBS[s]))
                        .collect(),
                };
                let got: std::collections::BTreeSet<String> = specs.iter().cloned().collect();
                prop_assert_eq!(&got, &want);
                prop_assert_eq!(got.len(), specs.len());

                let owner = oracle(&gens, pin, soft);
                for spec in &specs {
                    let sub = spec.strip_prefix("p/").unwrap();
                    let (repo, meta) = resolve_manifest(&chain, "p", sub, pins.get("p"), soft).unwrap();
                    let (i, (v, r)) = owner.unwrap();
                    prop_assert_eq!(repo, chain[i]);
                    let pkg_dir = chain[i].join("pkgs/p").join(repo_layout::encode_subpkg_path(sub));
                    let (gv, gr, _) = fields(&meta, &pkg_dir);
                    prop_assert_eq!((gv.as_str(), gr), (v, u64::from(r)));
                }
                if pin.is_none() {
                    for (i, g) in gens.iter().enumerate() {
                        let newest = g.iter().map(|&(_, v, r, _)| (VERS[v], r)).max_by(nvr_cmp);
                        let got = crate::max_available_nvr(chain[i], "p").unwrap();
                        prop_assert_eq!(got, newest.map(|(v, r)| (v.to_string(), r)));
                    }
                }
            }
        }
    }
}
