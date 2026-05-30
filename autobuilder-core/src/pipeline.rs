use std::fs;
use std::path::PathBuf;

use autobuilder_patch::{PatchStage, apply_stage};

use std::collections::BTreeMap;

use autobuilder_classify::{default_classifier, from_overrides};
use autobuilder_license::{LicenseReport, detect as detect_license};
use pkg_build::{BuildOutput, Phase, StripPolicy};
use pkg_format::{
    Deps, Drops, FileEntry, License, LicenseFileEntry, Manifest, MultiInstallable,
    PackageHeader, PayloadRef, Signature,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::overrides::PackageOverrides;
use crate::result::Warning;

use crate::dispatch::{ProbePlan, detect_applying, filter_disabled};
use crate::error::Error;
use crate::fetch::fetch;
use crate::probe::{BuildEnv, Probe};
use crate::result::BuildResult;
use crate::sources::SourceOrigin;
use crate::tree::UpstreamTree;
use crate::unpack::unpack;

pub use pkg_sign::PrivateKey;

/// Canonical in-sandbox path the autobuilder pipeline asks
/// `pkg-sandbox` to surface the per-job host work directory at.
/// Constant by convention: every host the fleet builds on agrees
/// on this value, so any string a build embeds in a delivered
/// file (CFLAGS `-ffile-prefix-map` argument text, libtool `.la`
/// paths, pkg-config `.pc` paths, `getcwd()` captures, DWARF
/// `__FILE__` macros) ends up host-invariant. Zero host setup:
/// pkg-sandbox creates a tmpfs root inside the userns child and
/// pivots into it.
pub const BUILD_NS_ROOT: &str = "/build";

/// Pipeline-level paths the caller supplies.
///
/// `work_root` is where sources are unpacked, patches are applied,
/// and the build phase runs. `cache_root` is the content-addressed
/// archive cache (see `fetch::cache_path` for the layout).
///
/// Both are explicit parameters rather than XDG-resolved defaults:
/// the autobuilder is a library and should not impose user-cache
/// policy on its callers (CLI, dispatcher, tests).
/// Additional pipeline-level config (sandbox tuning, output dir for
/// emitted manifests) will be folded onto this struct as it lands.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub work_root: PathBuf,
    pub cache_root: PathBuf,
    /// Optional pre-assembled sysroot for this build. Threaded
    /// through to every probe's `BuildEnv` and ultimately to the
    /// sandbox's bind-mount setup. `None` keeps the host-toolchain
    /// behaviour.
    pub sysroot: Option<PathBuf>,
    /// Caller-supplied package identity, e.g. parsed from urlinux's
    /// `recipe.toml`. When present, this is the top-precedence
    /// source for name / version / release / arch -- the resolver
    /// returns it as-is and skips the overrides.toml / URL /
    /// tree-basename fallback chain. The dispatcher passes recipe.toml's
    /// `[recipe]` block through here; tests typically leave it
    /// `None` to exercise the fallback path.
    pub identity_hint: Option<PackageIdentity>,
    /// Manifests of the build closure -- the packages assembled into
    /// `sysroot`. Used at manifest-emit to build the directory-
    /// ownership map: a directory a closure package owns is pruned
    /// from this build's own contents (it references rather than ships
    /// it). Empty (the default, and what stage-0 / host-toolchain
    /// builds pass) prunes nothing. See `docs/design/autobuilder.md`
    /// "Directory ownership and derived requires".
    pub closure_manifests: Vec<pkg_format::Manifest>,
    /// Whether the build strips ELF and emits a separate debug tree.
    /// Production callers pass `StripPolicy::Separate`; until elfutils
    /// is in the buildroot a missing eu-strip is a soft warning, so this
    /// is safe to leave on. Tests pass `StripPolicy::Off` to stay
    /// independent of whether the host happens to ship eu-strip. See
    /// `docs/design/debuginfo.md`.
    pub strip: StripPolicy,
}

/// End-to-end autobuilder pipeline.
///
/// Currently implements:
///   1. Fetch every source in `tree.sources` (cache-first; downloads
///      on miss; sha256-verified).
///   2. Unpack each source into `config.work_root`, respecting the
///      source's `unpack_to` subpath.
///   3. Apply `pre-probe`-stage patches via `autobuilder-patch`.
///   4. Dispatch the probe set: detect which probes apply to the
///      unpacked source tree. Duplicate probe names surface here.
///   5. Apply `build`-stage patches via `autobuilder-patch`.
///   6. Collect build plans from the applying probes. Each probe
///      gets its own staging directory under
///      `work_root/staging/<probe-name>`, so plan execution can
///      install into a probe-private tree.
///   7. Cross-probe `owned_files()` overlap check. Any
///      `PathPattern` claimed by two or more applying probes is a
///      hard error (`Error::ProbeOverlap`). The check uses exact-
///      string pattern matching; full glob-intersection is a
///      future refinement when a real upstream surfaces a case
///      the exact-match heuristic misses.
///   8. Execute each `ProbePlan` through `pkg_build::run` into the
///      probe-private staging dir from step 6. Per-probe
///      `BuildOutput`s are collected; pkg-build errors surface as
///      `Error::BuildFailed { probe, message }`. The outputs are
///      kept for the upcoming classify, license, emit and sign
///      stages.
///   9. Apply `post-build`-stage patches via `autobuilder-patch`.
///      Operates on `work_root` (the source tree). The
///      autobuilder-patch spec describes these as "between build
///      and install"; given pkg-build runs build+install in one
///      pass, the practical reading is "after all build phases
///      finish, before classify/emit reads the tree."
///  10. Classify the aggregated staging file set into subpackages
///      via `autobuilder-classify`. Files from every probe's
///      `BuildOutput.files` are concatenated (the overlap check
///      at step 7 guarantees no path is claimed twice), then run
///      through a classifier built from
///      `default_classifier()` + `tree.overrides.classify`.
///  11. License discovery via `autobuilder-license::detect` on the
///      source tree. Filename-based candidate recognition (LICENSE,
///      COPYING, NOTICE, etc.) feeds askalono for SPDX matching;
///      the aggregate goes onto every emitted subpackage manifest
///      and low-confidence files surface as warnings.
///  12. Merge per-probe staging trees into a single `_merged`
///      directory under `work_root/staging/_merged/`. Regular
///      files are hardlinked (with a copy fallback); symlinks are
///      recreated; directories are created with their declared
///      mode. The unified file list is the input that
///      `pkg-payload::write_payload` walks to build each
///      subpackage's `.pkg-data` blob.
///  13. Emit one `Manifest` and one `(payload_path, bytes)` per
///      classified subpackage. Package identity comes from the
///      `[package]` section of overrides.toml (the version
///      resolution chain -- probes, URL parse, tree basename --
///      is not wired yet; missing fields error with
///      `Error::MissingPackageMetadata`). Payload bytes are
///      `pkg-payload::write_payload`'s tar.zst output.
///  14. Signing: when `signing_key` is `Some`, each emitted manifest
///      is signed via `pkg_sign::sign` over its canonical bytes;
///      `signature.algorithm` / `public_key` / `value` are filled
///      from the supplied key. When `signing_key` is `None`, every
///      manifest carries a zero-byte ed25519-shaped placeholder
///      signature and a `Warning { kind: "unsigned" }` is appended
///      to `BuildResult.warnings`.
///
/// `probes` is a caller-supplied slice rather than an internal
/// registry: autobuilder-core owns the `Probe` trait, so depending
/// on every probe crate to materialize a default set would invert
/// the dependency direction and create a cycle. The runner
/// (`dispatcher`) composes the probe set and hands it
/// in; tests pass small stub sets directly.
pub fn run(
    tree: &UpstreamTree,
    probes: &[Box<dyn Probe>],
    config: &RunConfig,
    signing_key: Option<&PrivateKey>,
) -> Result<BuildResult, Error> {
    fs::create_dir_all(&config.work_root).map_err(|source| Error::Read {
        path: config.work_root.clone(),
        source,
    })?;

    eprintln!(
        "autobuilder-core: materializing {} source(s):",
        tree.sources.sources.len()
    );
    let mut stripped_prefix: Option<String> = None;
    for source in &tree.sources.sources {
        let dest = config.work_root.join(&source.unpack_to);
        let prefix = match &source.origin {
            SourceOrigin::Remote { url } => {
                let archive = fetch(source, &config.cache_root)?;
                let prefix = unpack(&archive, &dest)?;
                eprintln!(
                    "  + {} {} sha256={} -> {}{}",
                    source.name,
                    url,
                    source.sha256,
                    dest.display(),
                    prefix
                        .as_deref()
                        .map(|p| format!(" (stripped prefix {p}/)"))
                        .unwrap_or_default()
                );
                prefix
            }
            SourceOrigin::InTree { path } => {
                let src_dir = tree.root.join(path);
                copy_tree(&src_dir, &dest)?;
                eprintln!(
                    "  + {} (in-tree {}) digest={} -> {}",
                    source.name,
                    src_dir.display(),
                    source.sha256,
                    dest.display()
                );
                None
            }
        };
        // Capture the prefix of the first primary source only -- it
        // drives package identity. Secondary sources (auxiliary
        // archives) shouldn't shadow it. In-tree sources have no
        // stripped prefix.
        if stripped_prefix.is_none() && source.unpack_to == std::path::PathBuf::from(".") {
            stripped_prefix = prefix;
        }
    }

    log_patch_stage(&tree.patches, PatchStage::PreProbe, "pre-probe");
    apply_stage(&tree.patches, PatchStage::PreProbe, &config.work_root)?;

    let applying = detect_applying(probes, &config.work_root)?;
    let applying = filter_disabled(applying, &tree.overrides.disabled_probes);
    if applying.is_empty() {
        eprintln!("autobuilder-core: no probes apply to source tree");
    } else {
        eprintln!(
            "autobuilder-core: probes applying: {}",
            applying
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    log_patch_stage(&tree.patches, PatchStage::Build, "build");
    apply_stage(&tree.patches, PatchStage::Build, &config.work_root)?;

    let plans = collect_build_plans(&applying, tree, &config.work_root, config.sysroot.as_deref());

    check_owned_files_overlap(&applying, &config.work_root)?;

    eprintln!("autobuilder-core: executing {} build plan(s):", plans.len());
    for pp in &plans {
        eprintln!("  + probe {}:", pp.probe);
        for phase in &pp.plan.phases {
            eprintln!("      {}: {}", phase.name(), render_phase_cmd(phase));
        }
    }
    let phase_timeout = tree
        .overrides
        .build
        .timeout_secs
        .map(std::time::Duration::from_secs);
    // Canonical per-package build hostname from the recipe-declared
    // identity (deterministic, so it never perturbs a build but stamps
    // reproducible provenance into anything reading uname/gethostname,
    // e.g. perl's Config cf_email). None when no identity hint is given.
    let build_hostname = config.identity_hint.as_ref().map(|id| {
        pkg_build::canonical_build_hostname(&id.name, &id.version, &id.release.to_string())
    });
    let outputs =
        execute_build_plans(plans, &config.work_root, phase_timeout, build_hostname, config.strip)?;
    eprintln!(
        "autobuilder-core: build complete, {} probe(s) produced output:",
        outputs.len()
    );
    for (probe, out) in &outputs {
        eprintln!(
            "  + {}: {} file(s) -> {}",
            probe,
            out.files.len(),
            out.staging.display()
        );
    }

    // Did the install phase actually install anything? Run this
    // before `inject_license_install` adds /usr/share/pkg-licenses/
    // entries -- otherwise a degenerate recipe whose make-install
    // is a no-op produces a "package" consisting solely of
    // auto-installed license boilerplate, and the failure goes
    // unnoticed. Surfaces as EmptyInstall -> JobFailureKind::Compile
    // so designer's runner files it as a novel_failure block the
    // recipe author can iterate on.
    check_install_nonempty(&outputs)?;

    log_patch_stage(&tree.patches, PatchStage::PostBuild, "post-build");
    apply_stage(&tree.patches, PatchStage::PostBuild, &config.work_root)?;

    let mut subpackages = classify_outputs(&outputs, &tree.overrides.classify);
    eprintln!(
        "autobuilder-core: classified into {} subpackage(s): {}",
        subpackages.len(),
        subpackages.keys().cloned().collect::<Vec<_>>().join(", ")
    );

    let licenses = discover_licenses(&config.work_root)?;
    eprintln!(
        "autobuilder-core: license aggregate {} ({} file(s))",
        licenses.aggregate.as_str(),
        licenses.per_file.len()
    );

    let (merged_root, _merged_files) = merge_staging(&config.work_root, &outputs)?;

    let identity = resolve_package_identity(
        &tree.sources,
        &tree.overrides.package,
        &config.work_root,
        stripped_prefix.as_deref(),
        config.identity_hint.as_ref(),
    )?;
    eprintln!(
        "autobuilder-core: package identity {}-{}-{}.{}",
        identity.name, identity.version, identity.release, identity.arch
    );

    // Materialize discovered license files into the main
    // subpackage as actual installable artifacts under
    // /usr/share/pkg-licenses/<pkgname>/. Without this step the
    // manifest's [license].files carries bare source-tree paths
    // (e.g. "COPYING") and pkg-format::parse later rejects them
    // as non-absolute.
    let license_remap = crate::license_install::inject_license_install(
        &merged_root,
        &config.work_root,
        &identity.name,
        &licenses,
        &mut subpackages,
    )?;

    // Directory-ownership map for the build closure: drives contents
    // pruning in emit. Empty closure -> empty map -> no pruning.
    let ownership = crate::ownership::OwnershipMap::from_manifests(&config.closure_manifests);
    let (mut manifests, payloads) = emit_manifests(
        &identity,
        &subpackages,
        &licenses,
        &license_remap,
        &merged_root,
        &tree.overrides,
        &ownership,
    )?;
    eprintln!("autobuilder-core: emitted {} manifest(s):", manifests.len());
    for m in &manifests {
        let p = &m.package;
        eprintln!(
            "  + {}/{}-{}-{}.{}",
            p.name, p.subpkg, p.version, p.release, p.arch
        );
    }

    let mut warnings = Vec::new();
    if let Some(key) = signing_key {
        let pubkey_hex = pkg_sign::encode_pubkey(&key.public_key());
        for manifest in manifests.iter_mut() {
            manifest.signature.algorithm = "ed25519".to_string();
            manifest.signature.public_key = pubkey_hex.clone();
            let sig = pkg_sign::sign(key, manifest);
            manifest.signature.value = hex::encode(sig.as_bytes());
        }
    } else {
        warnings.push(Warning::new(
            "unsigned",
            "no signing_key supplied; manifests carry a placeholder ed25519 signature and must be re-signed before publication.",
        ));
    }
    if !licenses.low_confidence.is_empty() {
        warnings.push(Warning::new(
            "license-low-confidence",
            format!(
                "{} file(s) matched license templates below the high-confidence threshold; see autobuilder-license output for the list",
                licenses.low_confidence.len()
            ),
        ));
    }
    if !licenses.conflicts.is_empty() {
        warnings.push(Warning::new(
            "license-conflict",
            format!(
                "{} known license conflict pair(s) detected; review aggregate SPDX expression",
                licenses.conflicts.len()
            ),
        ));
    }

    Ok(BuildResult {
        manifests,
        payloads,
        warnings,
    })
}

/// Final package coordinate (name / version / release / arch) used
/// to populate every subpackage's `PackageHeader` and to compose
/// each payload's repository path. Public so callers (the
/// dispatcher in particular) can construct one from urlinux's
/// `recipe.toml` and pass it as `RunConfig.identity_hint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageIdentity {
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
}

/// Recursively copy an in-tree source directory into the work tree.
///
/// Files keep their permission bits (so a script's exec bit survives)
/// but get their mtime normalized to the epoch, mirroring the
/// deterministic-tar unpack path so an in-tree build is as
/// reproducible as a tarball one. Symlinks are recreated verbatim.
fn copy_tree(src: &Path, dest: &Path) -> Result<(), Error> {
    fs::create_dir_all(dest).map_err(|source| Error::Read {
        path: dest.to_path_buf(),
        source,
    })?;
    let read = fs::read_dir(src).map_err(|source| Error::Read {
        path: src.to_path_buf(),
        source,
    })?;
    for entry in read {
        let entry = entry.map_err(|source| Error::Read {
            path: src.to_path_buf(),
            source,
        })?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        let ft = entry.file_type().map_err(|source| Error::Read {
            path: from.clone(),
            source,
        })?;
        if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&from).map_err(|source| Error::Read {
                path: from.clone(),
                source,
            })?;
            std::os::unix::fs::symlink(&target, &to).map_err(|source| Error::Read {
                path: to.clone(),
                source,
            })?;
        } else {
            fs::copy(&from, &to).map_err(|source| Error::Read {
                path: from.clone(),
                source,
            })?;
            let f = fs::File::open(&to).map_err(|source| Error::Read {
                path: to.clone(),
                source,
            })?;
            f.set_modified(std::time::SystemTime::UNIX_EPOCH)
                .map_err(|source| Error::Read {
                    path: to.clone(),
                    source,
                })?;
        }
    }
    Ok(())
}

/// Resolve package identity. Per-field precedence:
///
///   1. `RunConfig.identity_hint` (urlinux's `recipe.toml`-derived
///      identity, threaded in by the dispatcher). Returned as-is
///      when set -- the recipe-shape file is the canonical source
///      of truth and no other slot in the chain should second-guess
///      it.
///   2. Explicit `overrides.toml [package]` field (always wins when
///      set -- the maintainer's nudge beats any heuristic).
///   3. URL parse of the first source's archive filename
///      (e.g. `foo-1.2.3.tar.gz` -> `("foo", "1.2.3")`).
///   4. Tree-basename parse of the single top-level directory the
///      unpack stage created under `work_root` (same `<name>-<version>`
///      shape as upstream tarballs).
///   5. Hard `Error::MissingPackageMetadata`.
///
/// Probe-reported metadata (the leftmost slot in the maintainer-
/// approved chain documented in STATUS) is not wired: probes don't
/// have a version-reporting capability today. When they do, this
/// function gains a probe-output parameter and a slot between
/// override and URL-parse.
///
/// `release` defaults to 1, `arch` defaults to `"x86_64"`; both are
/// override-only -- neither URL nor tree-basename carry that info.
fn resolve_package_identity(
    sources: &crate::sources::SourcesToml,
    package: &PackageOverrides,
    work_root: &Path,
    unpacked_basename: Option<&str>,
    identity_hint: Option<&PackageIdentity>,
) -> Result<PackageIdentity, Error> {
    // urlinux's recipe.toml is the canonical source of identity when
    // the caller supplies one. Skip the heuristic chain entirely so
    // the recipe-shape file is never second-guessed.
    if let Some(hint) = identity_hint {
        return Ok(hint.clone());
    }
    let url_parsed = sources
        .sources
        .first()
        .and_then(|s| match &s.origin {
            SourceOrigin::Remote { url } => parse_name_version_from_url(url),
            SourceOrigin::InTree { .. } => None,
        });

    // Prefer the unpacked top-level prefix recorded by the unpack
    // stage (e.g. `hello-1.0.0` stripped from `hello-1.0.0/...`).
    // Fall back to scanning work_root for a single top-level dir
    // (handles zip archives + the no-strip case).
    let tree_basename = unpacked_basename
        .map(|s| s.to_string())
        .or_else(|| work_root_unpacked_basename(work_root));
    let tree_parsed = tree_basename
        .as_deref()
        .and_then(parse_name_version_from_filename);

    let name = package
        .name
        .clone()
        .or_else(|| url_parsed.as_ref().map(|(n, _)| n.clone()))
        .or_else(|| tree_parsed.as_ref().map(|(n, _)| n.clone()))
        .ok_or(Error::MissingPackageMetadata { field: "name" })?;
    let version = package
        .version
        .clone()
        .or_else(|| url_parsed.as_ref().map(|(_, v)| v.clone()))
        .or_else(|| tree_parsed.as_ref().map(|(_, v)| v.clone()))
        .ok_or(Error::MissingPackageMetadata { field: "version" })?;
    let release = package.release.unwrap_or(1);
    let arch = package.arch.clone().unwrap_or_else(|| "x86_64".to_string());
    Ok(PackageIdentity {
        name,
        version,
        release,
        arch,
    })
}

/// Parse `<name>-<version>` from an archive URL by stripping known
/// archive extensions and finding the rightmost `-` whose right side
/// begins with an ASCII digit (version starts with a number). Returns
/// `None` if the URL has no path segment or the filename doesn't
/// match a `name-version.ext` shape.
fn parse_name_version_from_url(url: &str) -> Option<(String, String)> {
    let last_segment = url.rsplit('/').next()?;
    parse_name_version_from_filename(last_segment)
}

/// Parse `<name>-<version>` from a filename or directory basename
/// shaped like upstream tarball releases: `foo-1.2.3.tar.gz`,
/// `libpcre2-10.42.tar.xz`, `gcc-13.2.0` (already unpacked dir).
fn parse_name_version_from_filename(filename: &str) -> Option<(String, String)> {
    let stripped = strip_archive_ext(filename);
    let bytes = stripped.as_bytes();
    for (i, &b) in bytes.iter().enumerate().rev() {
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let name = &stripped[..i];
            let version = &stripped[i + 1..];
            if !name.is_empty() && !version.is_empty() {
                return Some((name.to_string(), version.to_string()));
            }
        }
    }
    None
}

/// Common archive extensions stripped before parsing a `name-version`
/// shape out of an upstream tarball filename. Order matters: longer
/// compound extensions (`.tar.gz`) must be tried before their inner
/// piece (`.tar`).
fn strip_archive_ext(name: &str) -> &str {
    const EXTS: &[&str] = &[
        ".tar.gz",
        ".tar.xz",
        ".tar.zst",
        ".tar.bz2",
        ".tar.lz",
        ".tar.lzma",
        ".tgz",
        ".txz",
        ".tbz2",
        ".tar",
        ".zip",
    ];
    for ext in EXTS {
        if let Some(s) = name.strip_suffix(ext) {
            return s;
        }
    }
    name
}

/// Best-effort: if `work_root` contains exactly one visible top-level
/// directory (i.e. the unpacked archive's root), return its name.
/// `staging/` is the pipeline's own build-time scratch and is
/// skipped, as are dotfiles.
fn work_root_unpacked_basename(work_root: &Path) -> Option<String> {
    let entries = fs::read_dir(work_root).ok()?;
    let mut dirs: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().ok().is_some_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.') && n != "staging")
        .collect();
    if dirs.len() == 1 {
        Some(dirs.pop().unwrap())
    } else {
        None
    }
}

/// Build one Manifest + one payload blob per subpackage.
fn emit_manifests(
    identity: &PackageIdentity,
    subpackages: &BTreeMap<String, Vec<FileEntry>>,
    licenses: &LicenseReport,
    license_remap: &std::collections::HashMap<std::path::PathBuf, String>,
    merged_root: &Path,
    overrides: &crate::overrides::OverridesToml,
    ownership: &crate::ownership::OwnershipMap,
) -> Result<(Vec<Manifest>, Vec<(std::path::PathBuf, Vec<u8>)>), Error> {
    let mut manifests = Vec::with_capacity(subpackages.len());
    let mut payloads = Vec::with_capacity(subpackages.len());

    for (subpkg, files) in subpackages {
        // Directory-ownership derivations (see docs/design/autobuilder.md
        // "Directory ownership and derived requires"). Compute requires
        // from the full contents (every owned directory the package
        // installs into -> requires its owner), then prune the
        // directories a closure dependency owns from what this package
        // ships. Empty closure -> both are no-ops.
        let derived_requires = ownership.derived_requires(&identity.name, files);
        let pruned = ownership.prune_owned_dirs(&identity.name, files);
        let files = &pruned;
        let header = PackageHeader {
            name: identity.name.clone(),
            subpkg: subpkg.clone(),
            version: identity.version.clone(),
            release: identity.release,
            arch: crate::arch_detect::subpackage_arch(files, merged_root, &identity.arch),
        };

        let license = License {
            spdx: licenses.aggregate.as_str().to_string(),
            files: {
                // Source-relative paths come out of askalono; the
                // license_install pass produced a remap to the
                // absolute /usr/share/pkg-licenses/<pkg>/ form.
                // Fall back to source-relative only if the remap
                // is missing the key (shouldn't happen in
                // practice; treat as defensive).
                let mut entries: Vec<LicenseFileEntry> = licenses
                    .per_file
                    .iter()
                    .map(|(p, spdx)| {
                        let install = license_remap
                            .get(p)
                            .cloned()
                            .unwrap_or_else(|| p.to_string_lossy().into_owned());
                        LicenseFileEntry {
                            path: install,
                            spdx: spdx.as_str().to_string(),
                        }
                    })
                    .collect();
                entries.sort_by(|a, b| a.path.cmp(&b.path));
                entries
            },
        };

        let mut manifest = Manifest {
            package: header,
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires: {
                    // Operator-declared requires, plus the ownership-
                    // derived ones (the owner of every directory this
                    // package installs into). Deduped via the map;
                    // an operator-declared entry keeps its constraint.
                    let mut requires: BTreeMap<String, String> = overrides
                        .extra_requires
                        .iter()
                        .map(|r| (r.clone(), String::new()))
                        .collect();
                    for owner in &derived_requires {
                        requires.entry(owner.clone()).or_default();
                    }
                    requires
                },
                provides: Default::default(),
                conflicts: overrides
                    .extra_conflicts
                    .iter()
                    .map(|c| (c.clone(), String::new()))
                    .collect(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license,
            files: files.clone(),
            signature: placeholder_signature(),
        };

        let mut bytes = Vec::new();
        pkg_payload::write_payload(merged_root, &manifest, &mut bytes).map_err(|e| {
            Error::EmitPayload {
                path: format!(
                    "{}/{}/{}/{}/{}/pkg-data",
                    manifest.package.name,
                    manifest.package.subpkg,
                    manifest.package.version,
                    manifest.package.release,
                    manifest.package.arch
                ),
                message: e.to_string(),
            }
        })?;

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let payload_sha = format!("{:064x}", hasher.finalize());
        let payload_size = bytes.len() as u64;
        manifest.payload = PayloadRef {
            algorithm: "tar.zst".to_string(),
            sha256: payload_sha,
            size: payload_size,
        };

        let payload_path = std::path::PathBuf::from(format!(
            "{}/{}/{}/{}/{}/pkg-data",
            manifest.package.name,
            manifest.package.subpkg,
            manifest.package.version,
            manifest.package.release,
            manifest.package.arch
        ));

        manifests.push(manifest);
        payloads.push((payload_path, bytes));
    }

    Ok((manifests, payloads))
}

/// A zero-byte ed25519-shaped placeholder. pkg-format's parse-time
/// signature shape check accepts 64-char lowercase-hex public_key
/// and 128-char lowercase-hex value with algorithm = "ed25519";
/// this passes that check without committing to a real key. Real
/// signing comes when pkg-sign exposes its private-key type.
fn placeholder_signature() -> Signature {
    Signature {
        algorithm: "ed25519".to_string(),
        public_key: "0".repeat(64),
        value: "0".repeat(128),
    }
}

/// Materialize every probe's installed file at the same relative
/// path inside `work_root/staging/_merged`, returning the merged
/// directory and the unified `FileEntry` list.
///
/// Regular files are hardlinked when possible (falls back to a
/// byte-copy on cross-device or other ENOTSUP errors). Symlinks
/// are recreated by re-symlink-ing the same target. Directories
/// are created with their declared mode. The cross-probe overlap
/// check at step 7 guarantees that no two probes contribute the
/// same path, so the merge never has to choose between conflicting
/// owners.
fn merge_staging(
    work_root: &PathBuf,
    outputs: &[(String, BuildOutput)],
) -> Result<(PathBuf, Vec<FileEntry>), Error> {
    let merged = work_root.join("staging").join("_merged");
    std::fs::create_dir_all(&merged).map_err(|source| Error::Read {
        path: merged.clone(),
        source,
    })?;

    let mut files: Vec<FileEntry> = Vec::new();
    for (_probe, output) in outputs {
        for fe in &output.files {
            let rel = strip_leading_slash(fe.path());
            let dst = merged.join(&rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Read {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            match fe {
                FileEntry::Directory(d) => {
                    std::fs::create_dir_all(&dst).map_err(|source| Error::Read {
                        path: dst.clone(),
                        source,
                    })?;
                    std::fs::set_permissions(
                        &dst,
                        std::fs::Permissions::from_mode(d.mode),
                    )
                    .map_err(|source| Error::Read {
                        path: dst.clone(),
                        source,
                    })?;
                }
                FileEntry::Regular(_) => {
                    let src = output.staging.join(&rel);
                    if dst.exists() {
                        continue;
                    }
                    if std::fs::hard_link(&src, &dst).is_err() {
                        std::fs::copy(&src, &dst).map_err(|source| Error::Read {
                            path: dst.clone(),
                            source,
                        })?;
                    }
                }
                FileEntry::Symlink(s) => {
                    if dst.exists() {
                        continue;
                    }
                    std::os::unix::fs::symlink(&s.target, &dst).map_err(|source| {
                        Error::Read {
                            path: dst.clone(),
                            source,
                        }
                    })?;
                }
            }
            files.push(fe.clone());
        }
    }
    Ok((merged, files))
}

fn strip_leading_slash(p: &str) -> String {
    p.strip_prefix('/').unwrap_or(p).to_string()
}

/// Walk the source tree for LICENSE-style files and produce a
/// `LicenseReport` (aggregate SPDX, per-file matches, conflicts,
/// low-confidence list). Mapped to `Error::LicenseDiscovery` on
/// failure; an empty source tree yields a `NOASSERTION` aggregate
/// without erroring.
fn discover_licenses(source_tree: &PathBuf) -> Result<LicenseReport, Error> {
    detect_license(source_tree).map_err(|e| Error::LicenseDiscovery {
        message: e.to_string(),
    })
}

/// Concatenate `FileEntry`s from every probe's `BuildOutput` and
/// route them through the path-glob classifier.
///
/// The classifier is built from `autobuilder_classify::default_classifier()`
/// layered with per-package `ClassifyOverrides` (from
/// `overrides.toml`). The result is keyed by subpackage name
/// (`"libs"`, `"devel"`, `"lang/de_DE"`, ...); the package name
/// is folded in at the manifest-emit stage, not here.
///
/// Trigger-owned ghost paths (see `triggers_core::ghost_paths`) are
/// dropped before classification: those files are generated at install
/// time by a trigger and must not appear in any package manifest.
fn classify_outputs(
    outputs: &[(String, BuildOutput)],
    overrides: &autobuilder_classify::ClassifyOverrides,
) -> BTreeMap<String, Vec<FileEntry>> {
    let classifier = from_overrides(&default_classifier(), overrides);
    let ghosts = triggers_core::ghost_paths();
    let mut files: Vec<FileEntry> = Vec::new();
    for (_probe, output) in outputs {
        for f in &output.files {
            if ghosts.iter().any(|g| *g == f.path()) {
                continue;
            }
            files.push(f.clone());
        }
    }
    classifier.classify(&files)
}

/// Run each `ProbePlan` through `pkg_build::run` into its probe-
/// private staging dir, returning one `BuildOutput` per probe.
///
/// Staging directories live under `work_root/staging/<probe-name>`
/// (matching `collect_build_plans`). They are created here right
/// before `pkg_build::run` runs, because pkg-build expects the
/// directory to exist when it walks staging afterwards.
fn execute_build_plans(
    plans: Vec<ProbePlan>,
    work_root: &PathBuf,
    phase_timeout: Option<std::time::Duration>,
    hostname: Option<String>,
    strip: StripPolicy,
) -> Result<Vec<(String, BuildOutput)>, Error> {
    let staging_root = work_root.join("staging");
    let mut outputs = Vec::with_capacity(plans.len());
    for ProbePlan { probe, plan } in plans {
        let staging = staging_root.join(&probe);
        std::fs::create_dir_all(&staging).map_err(|source| Error::Read {
            path: staging.clone(),
            source,
        })?;
        // pkg_build streams each phase's stdout+stderr to the
        // worker's stderr live (see pkg-build/src/run.rs TeeSink),
        // so the worker log file already carries every byte by the
        // time the call returns. Just mark the probe boundary so
        // operators reading the log can see which probe owned the
        // phases that just ran.
        let output = pkg_build::run_with_strip(
            plan,
            &staging,
            phase_timeout,
            hostname.clone(),
            strip,
        )
        .map_err(|e| {
            if let pkg_build::Error::PhaseFailed { phase, status, .. } = &e {
                eprintln!(
                    "---- autobuilder-core: probe {probe:?} phase {phase:?} FAILED ({status:?}) ----"
                );
            }
            Error::BuildFailed {
                probe: probe.clone(),
                message: e.to_string(),
            }
        })?;
        eprintln!("---- autobuilder-core: probe {probe:?} done ----");
        outputs.push((probe, output));
    }
    Ok(outputs)
}

/// Reject a build whose install phase ran to completion but
/// produced no actual content. Counts regular files and symlinks
/// across every probe's `BuildOutput.files`; directories alone
/// don't count (an empty `/usr` is not a package). Runs *before*
/// `inject_license_install` would add `/usr/share/pkg-licenses/
/// <pkg>/...` entries, so the check sees only what the recipe
/// itself installed -- the auto-licenses can't mask a no-op
/// `make install`.
///
/// `outputs` empty (no probe applied) is *also* an EmptyInstall:
/// for a recipe we were asked to build, "no build-system probe
/// matched the source tree" is a failure, not a no-op. Letting it
/// through is exactly how the glibc / kernel-headers builds shipped
/// license-only packages -- classification yielded nothing, then
/// `inject_license_install` fabricated a `main` subpackage out of
/// the discovered COPYING files and `emit_manifests` published it.
/// Failing here, before license injection, keeps that phantom
/// package from ever existing.
fn check_install_nonempty(outputs: &[(String, BuildOutput)]) -> Result<(), Error> {
    let installed: usize = outputs
        .iter()
        .map(|(_, o)| {
            o.files
                .iter()
                .filter(|f| !matches!(f, FileEntry::Directory(_)))
                .count()
        })
        .sum();
    if installed == 0 {
        return Err(Error::EmptyInstall {
            probes: outputs.iter().map(|(n, _)| n.clone()).collect(),
        });
    }
    Ok(())
}

/// Render a phase's command line for the build-plan log: program
/// followed by space-joined args, or the script name for a Lua phase.
fn render_phase_cmd(phase: &Phase) -> String {
    match phase {
        Phase::Configure(c) | Phase::Build(c) | Phase::Check(c) | Phase::Install(c) => {
            let mut s = c.program.display().to_string();
            for arg in &c.args {
                s.push(' ');
                s.push_str(arg);
            }
            s
        }
        Phase::Lua(script) => format!("lua script {}", script.name),
    }
}

/// Emit a one-line banner for a patch stage when at least one patch
/// in the series targets it. Silent when the stage has no patches,
/// so quiet recipes stay quiet.
fn log_patch_stage(
    series: &autobuilder_patch::PatchSeries,
    stage: PatchStage,
    label: &str,
) {
    let n = series.patches.iter().filter(|p| p.stage == stage).count();
    if n > 0 {
        eprintln!("autobuilder-core: applying {n} {label} patch(es)");
    }
}

/// Fail if two applying probes claim ownership of the same
/// `PathPattern` (exact-string match).
///
/// Patterns are compared as strings, not interpreted as globs.
/// Glob intersection (`/usr/bin/*` vs `/usr/bin/foo`) is a future
/// refinement; the exact-match check catches the common case
/// where two probes naively declare ownership of `/usr/bin/*`.
/// Looking at the probe set ordering: the first probe that
/// declared a pattern is `probe_a`; the later one is `probe_b`.
fn check_owned_files_overlap(applying: &[&dyn Probe], source_tree: &PathBuf) -> Result<(), Error> {
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for probe in applying {
        for pattern in probe.owned_files(source_tree) {
            let key = pattern.0;
            if let Some(prev) = owner.get(&key) {
                return Err(Error::ProbeOverlap {
                    probe_a: prev.clone(),
                    probe_b: probe.name().to_string(),
                    pattern: key,
                });
            }
            owner.insert(key, probe.name().to_string());
        }
    }
    Ok(())
}

/// Build a `ProbePlan` for each applying probe.
///
/// Each probe gets a fresh `BuildEnv` whose `staging` points at
/// `work_root/staging/<probe-name>` -- a probe-private directory
/// where its install phase will land files. Plans from different
/// probes therefore install into disjoint trees; the cross-probe
/// overlap check (next commit) compares those trees.
///
/// `extra_env` is taken verbatim from `tree.overrides.extra_env`.
/// `source_date_epoch` and `arch` use placeholder values
/// (`0` / `"x86_64"`) for the MVP: SOURCE_DATE_EPOCH derivation
/// (max source-tree mtime) and arch selection (RunConfig field or
/// host detection) are both deliberately punted until the build
/// execution stage forces the discussion.
fn collect_build_plans(
    applying: &[&dyn Probe],
    tree: &UpstreamTree,
    work_root: &PathBuf,
    sysroot: Option<&Path>,
) -> Vec<ProbePlan> {
    // pkg-sandbox surfaces `work_root` (host) at `/build` inside
    // the sandbox via pivot_root. Every probe-visible path is
    // therefore composed in the in-sandbox view -- source_tree
    // is `/build`, env.staging is `/build/staging/<probe>` --
    // so any flag text or DESTDIR the probe bakes into build
    // commands is byte-identical across hosts.
    let source_tree_in_sandbox = PathBuf::from(BUILD_NS_ROOT);
    let staging_root_in_sandbox = source_tree_in_sandbox.join("staging");
    // Detect once per pipeline run: the sysroot is the same for
    // every probe, and the layout (which dir is real, which is a
    // symlink) doesn't change between probes.
    let libdir = crate::probe::detect_libdir(sysroot);
    applying
        .iter()
        .map(|p| {
            let env = BuildEnv {
                extra_env: tree.overrides.extra_env.clone(),
                source_date_epoch: 0,
                arch: "x86_64".to_string(),
                staging: staging_root_in_sandbox.join(p.name()),
                sysroot: sysroot.map(Path::to_path_buf),
                probe_args: tree
                    .overrides
                    .probe_args
                    .get(p.name())
                    .cloned()
                    .unwrap_or_default(),
                libdir: libdir.clone(),
                serial: tree.overrides.build.serial,
            };
            // Probes default to `work_dir: None`; the pipeline
            // owns the mapping (work_root host -> /build in-ns),
            // not the probe.
            let mut plan = p.build_plan(&source_tree_in_sandbox, &env);
            plan.work_dir = Some(work_root.clone());
            ProbePlan {
                probe: p.name().to_string(),
                plan,
            }
        })
        .collect()
}

#[cfg(test)]
mod copy_tree_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn copies_files_dirs_and_symlinks_with_normalized_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("source");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("Makefile"), b"all:\n").unwrap();
        let script = src.join("sub/gen.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("Makefile", src.join("link")).unwrap();

        let dest = tmp.path().join("work");
        copy_tree(&src, &dest).unwrap();

        assert_eq!(std::fs::read(dest.join("Makefile")).unwrap(), b"all:\n");
        assert_eq!(std::fs::read(dest.join("sub/gen.sh")).unwrap(), b"#!/bin/sh\n");
        // Exec bit survives the copy.
        let mode = std::fs::metadata(dest.join("sub/gen.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0);
        // Symlink recreated as a symlink pointing at the same target.
        let meta = std::fs::symlink_metadata(dest.join("link")).unwrap();
        assert!(meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(dest.join("link")).unwrap(),
            std::path::PathBuf::from("Makefile")
        );
        // mtime normalized to the epoch for determinism.
        let mtime = std::fs::metadata(dest.join("Makefile"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime, std::time::SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn missing_source_dir_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let res = copy_tree(&tmp.path().join("nope"), &tmp.path().join("work"));
        assert!(matches!(res, Err(Error::Read { .. })));
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn resolve_identity_hint_wins_over_everything() {
        // The hint is the dispatcher's recipe.toml-derived identity.
        // It must be returned as-is even when overrides / URL parse /
        // tree basename would each propose a different value.
        let sources = crate::sources::SourcesToml {
            sources: vec![crate::sources::Source {
                name: "primary".into(),
                sha256: "aa".repeat(32),
                unpack_to: std::path::PathBuf::from("."),
                origin: SourceOrigin::Remote {
                    url: "https://example.com/decoy-99.0.0.tar.gz".into(),
                },
            }],
        };
        let pkg = PackageOverrides {
            name: Some("override-name".into()),
            version: Some("override-version".into()),
            release: Some(7),
            arch: Some("override-arch".into()),
        };
        let hint = PackageIdentity {
            name: "libxcrypt".into(),
            version: "4.5.2".into(),
            release: 2,
            arch: "x86_64".into(),
        };
        let tmp = tempfile::tempdir().unwrap();
        let got = resolve_package_identity(
            &sources,
            &pkg,
            tmp.path(),
            Some("decoy-99.0.0"),
            Some(&hint),
        )
        .unwrap();
        assert_eq!(got, hint);
    }

    #[test]
    fn resolve_identity_none_hint_falls_back_to_chain() {
        // Without a hint, overrides.toml still wins per the existing
        // chain.
        let sources = crate::sources::SourcesToml {
            sources: vec![crate::sources::Source {
                name: "primary".into(),
                sha256: "aa".repeat(32),
                unpack_to: std::path::PathBuf::from("."),
                origin: SourceOrigin::Remote {
                    url: "https://example.com/foo-1.0.0.tar.gz".into(),
                },
            }],
        };
        let pkg = PackageOverrides {
            name: Some("override-name".into()),
            version: Some("9.9.9".into()),
            release: Some(3),
            arch: Some("riscv64".into()),
        };
        let tmp = tempfile::tempdir().unwrap();
        let got =
            resolve_package_identity(&sources, &pkg, tmp.path(), None, None).unwrap();
        assert_eq!(got.name, "override-name");
        assert_eq!(got.version, "9.9.9");
        assert_eq!(got.release, 3);
        assert_eq!(got.arch, "riscv64");
    }

    #[test]
    fn strip_archive_ext_recognizes_compound_tar_variants() {
        assert_eq!(strip_archive_ext("foo-1.2.tar.gz"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.tar.xz"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.tar.zst"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.tar.bz2"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.tar.lz"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.tgz"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.zip"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.tar"), "foo-1.2");
    }

    #[test]
    fn strip_archive_ext_leaves_unknown_extensions_intact() {
        assert_eq!(strip_archive_ext("foo-1.2"), "foo-1.2");
        assert_eq!(strip_archive_ext("foo-1.2.exotic"), "foo-1.2.exotic");
    }

    #[test]
    fn parse_filename_extracts_name_and_version_for_simple_case() {
        assert_eq!(
            parse_name_version_from_filename("foo-1.2.3.tar.gz"),
            Some(("foo".to_string(), "1.2.3".to_string()))
        );
    }

    #[test]
    fn parse_filename_handles_hyphens_in_name() {
        // libpcre2-10.42 -- the rightmost '-' followed by a digit wins,
        // leaving the dash inside the name alone.
        assert_eq!(
            parse_name_version_from_filename("libpcre2-10.42.tar.xz"),
            Some(("libpcre2".to_string(), "10.42".to_string()))
        );
        assert_eq!(
            parse_name_version_from_filename("qt-base-6.5.0.tar.xz"),
            Some(("qt-base".to_string(), "6.5.0".to_string()))
        );
    }

    #[test]
    fn parse_filename_returns_none_without_version_dash() {
        assert_eq!(parse_name_version_from_filename("README.txt"), None);
        assert_eq!(parse_name_version_from_filename("plainname.tar.gz"), None);
    }

    #[test]
    fn parse_filename_trailing_dash_is_none_not_panic() {
        // The dash is the last byte: i + 1 == len. The bounds guard
        // must keep us from indexing bytes[i + 1]; weakening it
        // (< -> <=, or i + 1 -> i - 1 / i) would index out of range.
        assert_eq!(parse_name_version_from_filename("foo-"), None);
    }

    #[test]
    fn parse_filename_empty_name_is_none() {
        // Leading dash + digit: version is "1" but the name is empty.
        // Both halves must be non-empty (&&, not ||) to accept.
        assert_eq!(parse_name_version_from_filename("-1"), None);
    }

    #[test]
    fn parse_filename_returns_none_when_version_does_not_start_with_digit() {
        // No '-' is followed by a digit, so we never split.
        assert_eq!(parse_name_version_from_filename("foo-bar.tar.gz"), None);
    }

    #[test]
    fn parse_filename_skips_dashes_followed_by_non_digit() {
        // `foo-bar-2.0` -> the second '-' is the version split, name='foo-bar'.
        assert_eq!(
            parse_name_version_from_filename("foo-bar-2.0.tar.gz"),
            Some(("foo-bar".to_string(), "2.0".to_string()))
        );
    }

    #[test]
    fn parse_filename_handles_no_extension_case() {
        // Already-unpacked directory basename.
        assert_eq!(
            parse_name_version_from_filename("gcc-13.2.0"),
            Some(("gcc".to_string(), "13.2.0".to_string()))
        );
    }

    #[test]
    fn parse_url_takes_last_path_segment() {
        assert_eq!(
            parse_name_version_from_url("https://example.org/dl/foo-1.2.3.tar.gz"),
            Some(("foo".to_string(), "1.2.3".to_string()))
        );
        assert_eq!(
            parse_name_version_from_url("https://example.org/releases/v2/libfoo-2.10.tar.xz"),
            Some(("libfoo".to_string(), "2.10".to_string()))
        );
    }

    #[test]
    fn parse_url_returns_none_for_unparseable_segment() {
        assert_eq!(
            parse_name_version_from_url("https://example.org/dl/index.html"),
            None
        );
    }

    #[test]
    fn work_root_basename_finds_single_unpacked_directory() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("foo-1.2.3")).unwrap();
        assert_eq!(
            work_root_unpacked_basename(t.path()),
            Some("foo-1.2.3".to_string())
        );
    }

    #[test]
    fn work_root_basename_skips_staging_and_dotfiles() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("staging")).unwrap();
        fs::create_dir(t.path().join(".cache")).unwrap();
        fs::create_dir(t.path().join("foo-1.0")).unwrap();
        assert_eq!(
            work_root_unpacked_basename(t.path()),
            Some("foo-1.0".to_string())
        );
    }

    #[test]
    fn work_root_basename_returns_none_when_ambiguous() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("foo-1.0")).unwrap();
        fs::create_dir(t.path().join("bar-2.0")).unwrap();
        assert_eq!(work_root_unpacked_basename(t.path()), None);
    }

    #[test]
    fn work_root_basename_returns_none_for_missing_dir() {
        assert_eq!(
            work_root_unpacked_basename(Path::new("/nonexistent-path-for-test-12345")),
            None
        );
    }
}

#[cfg(test)]
mod classify_outputs_tests {
    use super::*;
    use pkg_build::EnvHash;
    use pkg_format::{DirectoryEntry, RegularFile};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    fn output(files: Vec<FileEntry>) -> (String, BuildOutput) {
        (
            "probe".to_string(),
            BuildOutput {
                staging: std::path::PathBuf::from("/dev/null"),
                files,
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )
    }

    #[test]
    fn ghost_paths_are_dropped_before_classification() {
        let outputs = vec![output(vec![
            reg("/usr/bin/tar"),
            reg("/usr/share/info/tar.info"),
            reg("/usr/share/info/dir"),
            reg("/etc/ld.so.cache"),
        ])];
        let overrides = autobuilder_classify::ClassifyOverrides::default();
        let buckets = classify_outputs(&outputs, &overrides);

        let all_paths: Vec<&str> = buckets
            .values()
            .flat_map(|v| v.iter().map(|f| f.path()))
            .collect();
        assert!(!all_paths.contains(&"/usr/share/info/dir"));
        assert!(!all_paths.contains(&"/etc/ld.so.cache"));
        assert!(all_paths.contains(&"/usr/bin/tar"));
        assert!(all_paths.contains(&"/usr/share/info/tar.info"));
    }

    #[test]
    fn ghost_filter_does_not_swallow_directory_entries_in_ghosted_trees() {
        // /usr/share/info itself (the directory) is not in the ghost list;
        // only the specific generated `dir` file is. The directory entry
        // must still be packaged so the trigger has a place to write `dir`.
        let outputs = vec![output(vec![
            dir("/usr/share/info"),
            reg("/usr/share/info/dir"),
        ])];
        let overrides = autobuilder_classify::ClassifyOverrides::default();
        let buckets = classify_outputs(&outputs, &overrides);

        let all_paths: Vec<&str> = buckets
            .values()
            .flat_map(|v| v.iter().map(|f| f.path()))
            .collect();
        assert!(all_paths.contains(&"/usr/share/info"));
        assert!(!all_paths.contains(&"/usr/share/info/dir"));
    }
}

#[cfg(test)]
mod check_install_nonempty_tests {
    use super::*;
    use pkg_build::EnvHash;
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    fn sym(path: &str, target: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry {
            path: path.into(),
            target: target.into(),
            uid: 0,
            gid: 0,
        })
    }

    fn out(name: &str, files: Vec<FileEntry>) -> (String, BuildOutput) {
        (
            name.to_string(),
            BuildOutput {
                staging: std::path::PathBuf::from("/dev/null"),
                files,
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )
    }

    #[test]
    fn no_probes_applied_is_empty_install() {
        // outputs.is_empty() means no build-system probe matched
        // the source tree. For a recipe we were asked to build,
        // that is a failure: nothing got installed, so the only
        // thing a manifest could carry is auto-injected licenses.
        // The empty `probes` vec tells the reader no probe ran.
        let err = check_install_nonempty(&[]).unwrap_err();
        match err {
            Error::EmptyInstall { probes } => assert!(probes.is_empty()),
            other => panic!("expected EmptyInstall, got {other:?}"),
        }
    }

    #[test]
    fn directories_only_is_empty_install() {
        // A make install that only ran `install -d /usr` and
        // installed nothing under it. This is the bug we exist
        // to catch: without this check the pkg-licenses pass
        // would later make the package look populated.
        let outputs = vec![out("make", vec![dir("/usr"), dir("/usr/share")])];
        let err = check_install_nonempty(&outputs).unwrap_err();
        match err {
            Error::EmptyInstall { probes } => assert_eq!(probes, vec!["make".to_string()]),
            other => panic!("expected EmptyInstall, got {other:?}"),
        }
    }

    #[test]
    fn single_regular_file_passes() {
        let outputs = vec![out("make", vec![dir("/usr/bin"), reg("/usr/bin/hello")])];
        check_install_nonempty(&outputs).unwrap();
    }

    #[test]
    fn symlink_alone_passes() {
        // A package whose only artifact is a symlink (e.g. an
        // alternatives-style compat shim) is still a real package.
        let outputs = vec![out("make", vec![sym("/usr/bin/awk", "gawk")])];
        check_install_nonempty(&outputs).unwrap();
    }

    #[test]
    fn empty_across_multiple_probes_is_empty_install() {
        // Two probes both produced only directory entries.
        // The aggregate decides; per-probe emptiness doesn't.
        let outputs = vec![
            out("cargo", vec![dir("/usr")]),
            out("make", vec![dir("/usr/share")]),
        ];
        let err = check_install_nonempty(&outputs).unwrap_err();
        match err {
            Error::EmptyInstall { probes } => {
                assert_eq!(probes, vec!["cargo".to_string(), "make".to_string()]);
            }
            other => panic!("expected EmptyInstall, got {other:?}"),
        }
    }

    #[test]
    fn nonempty_in_one_probe_is_enough() {
        // One probe installs nothing, another installs a file --
        // the aggregate is non-empty so the build proceeds.
        let outputs = vec![
            out("cargo", vec![dir("/usr")]),
            out("make", vec![reg("/usr/bin/hello")]),
        ];
        check_install_nonempty(&outputs).unwrap();
    }
}
