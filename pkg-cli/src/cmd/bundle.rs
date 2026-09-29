use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};

use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver};
use pkg_sign::PrivateKey;
use pkg_tar::{Closure, Sha256, TufSnapshot};
use repo_layout::PkgsTarget;
use sha2::Digest;

use crate::cli::{BundleCreateArgs, BundleInstallArgs};
use crate::cmd::{Ctx, Error};
use crate::common::sets::expand_set_specs;
use crate::common::store::BundleStore;
use crate::common::subpkg::expand_goals;
use crate::common::verbose;

/// The chain name `--from-repo-dir` gives the repo it adds.
const FROM_REPO_DIR: &str = "from-repo-dir";

/// A root read from targets.json: the package it names, and the digest of
/// the pkg-meta bytes targets.json signs for it -- the build's identity.
#[derive(Debug)]
struct Root {
    target: PkgsTarget,
    meta_sha256: String,
}

pub fn create(ctx: &Ctx, args: BundleCreateArgs) -> Result<(), Error> {
    let from_dir_ctx;
    let ctx = match &args.from_repo_dir {
        Some(dir) => {
            from_dir_ctx = with_repo_dir_on_top(ctx, dir)?;
            &from_dir_ctx
        }
        None => ctx,
    };
    // Fail before the network and the build of an index if the key is absent.
    let (key_label, key) = signing_key(&args)?;
    verbose::log(1, format!("sign bundle metadata with {key_label}"));
    // Current-only, not the full-history walk. A bundle is an offline
    // artifact someone unpacks and then updates, so it must carry the set the
    // pointer names -- the walk also sees every superseded subpkg still in the
    // store, and bundling those ships corpses that the first update removes.
    // BundleCreateArgs has no version-pinning flag, so nothing here wants
    // history.
    let roots_dir = roots_dir(&args);
    // Read first, so a wrong --tuf-dir fails before a whole chain resolve.
    let roots = match (&roots_dir, args.closure.is_empty()) {
        (Some(dir), true) => repo_roots(dir)?,
        (None, true) => {
            return Err(Error::InvalidArg(
                "nothing to bundle: name the roots with --closure, or point \
                 --from-repo-dir / --tuf-dir at the repo to bundle"
                    .into(),
            ));
        }
        _ => Vec::new(),
    };
    let specs: Vec<String> = if args.closure.is_empty() {
        roots
            .iter()
            .map(|r| format!("{}/{}", r.target.name, r.target.subpkg))
            .collect()
    } else {
        args.closure.clone()
    };
    let p = verbose::phase(format!("repo local {} (current)", ctx.repo_dir.display()));
    let heads = crate::common::current_index(ctx, crate::common::repo::Facet::Resolve)?;
    p.done_with(format!("{} ids", heads.ids().count()));
    if let Some(dir) = &roots_dir {
        let full = crate::common::full_manifests::FullManifests::new(ctx, &heads)?;
        check_roots(&roots, &heads, &full, dir)?;
    }
    // Expand `+name` set references. An offline bundle must be complete, so a
    // held member (no repo pins it) is fatal, as for compose.
    let expansion = expand_set_specs(ctx, &specs)?;
    if !expansion.held.is_empty() {
        return Err(Error::Bundle(format!(
            "set member(s) no repo in the chain pins: {}",
            expansion.held.join(", ")
        )));
    }
    // After set expansion, so a pin hiding inside a set member is caught too.
    crate::common::reject_version_pins(&expansion.specs)?;
    let p = verbose::phase(format!("expand {} spec(s)", expansion.specs.len()));
    let goals: Vec<Goal> = expand_goals(&heads, &expansion.specs, &crate::common::repo_labels(ctx), &[])?;
    p.done_with(format!("{} goal(s)", goals.len()));
    let p = verbose::phase(if args.full_closure {
        "resolve closure"
    } else {
        "collect named packages"
    });
    let resolved = if args.full_closure {
        Resolver::from_repo(&heads)
            .resolve(&goals)
            .map_err(|e| Error::Resolve(e.to_string()))?
    } else {
        named_only(&heads, &goals)?
    };
    p.done_with(format!("{} package(s)", resolved.install.len()));
    let repo_idx = super::compose::closure_index(ctx, &heads, &resolved)?;

    // The same store `install` fetches through: a closure resolved across a
    // chain has payloads in every repo of it, local or remote, and the bare
    // --payload-dir holds none of a configured chain's.
    let store = crate::common::payload_store_for(ctx)?;
    let mut manifests = Vec::with_capacity(resolved.install.len());
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    let p = verbose::phase(format!("collect {} payload(s)", resolved.install.len()));
    for selected in &resolved.install {
        verbose::log(3, format!("bundle + {}/{} {}", selected.id.name, selected.id.subpkg, selected.nvr()));
        let mset = repo_idx.candidates(&selected.id);
        // Version *and* release: two builds of one version can coexist in a
        // store, and matching on version alone picks whichever the index
        // happens to yield first -- putting the wrong build's payload in the
        // bundle. The current-only index above makes this near-unambiguous,
        // but the resolver selected an exact N-V-R and this should honour it.
        let m = mset
            .iter()
            .find(|m| m.package.version == selected.version && m.package.release == selected.release)
            .ok_or_else(|| {
                Error::Resolve(format!(
                    "selected {}/{} {} missing from repo index",
                    selected.id.name, selected.id.subpkg, selected.version
                ))
            })?;
        let mut sha = [0u8; 32];
        let raw = hex::decode(&m.payload.sha256)
            .map_err(|e| Error::Bundle(format!("decode payload sha256: {}", e)))?;
        if raw.len() != 32 {
            return Err(Error::Bundle("payload sha256 not 32 bytes".into()));
        }
        sha.copy_from_slice(&raw);
        // The store may be remote or span several repos; payload_dir is not
        // where the failure was.
        let payload_err = |e: std::io::Error| {
            Error::Bundle(format!(
                "payload {} for {}/{} {}-{}: {e}",
                m.payload.sha256, m.package.name, m.package.subpkg, m.package.version, m.package.release
            ))
        };
        let mut reader = store.open(&m.payload.sha256).map_err(payload_err)?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).map_err(payload_err)?;
        data_blobs.insert(sha, bytes);
        manifests.push(m.clone());
    }

    p.done_with(format!("{} payload(s)", data_blobs.len()));
    let snapshot = sign_bundle_metadata(&manifests, key)?;
    let closure = Closure { manifests, data_blobs };

    write_bundle_file(&args.output, &closure, &snapshot)?;
    if !ctx.json {
        println!("wrote bundle: {}", args.output.display());
    }
    Ok(())
}

/// Write a bundle beside `path` and rename it into place, so a refused
/// closure, a full disk or an interrupt never leaves a truncated bundle
/// under the final name, or clobbers a good one already there.
pub(crate) fn write_bundle_file(
    path: &std::path::Path,
    closure: &Closure,
    snapshot: &pkg_tar::TufSnapshot,
) -> Result<(), Error> {
    use std::io::Write;
    let mut refused = None;
    repo_layout::atomic_write_streamed(path, |f| {
        let mut w = BufWriter::new(f);
        if let Err(e) = pkg_tar::write_bundle(closure, snapshot, &mut w) {
            let io = std::io::Error::other(e.to_string());
            refused = Some(e);
            return Err(io);
        }
        w.flush()
    })
    .map_err(|source| match refused.take() {
        Some(e) => Error::Bundle(e.to_string()),
        None => Error::Io { path: path.to_path_buf(), source },
    })
}

/// Install a hand-carried bundle onto this system.
///
/// The bundle is its own index and its own payload store, both in memory:
/// nothing is written to a repository, and the machine needs none configured
/// to accept one. The transaction is the ordinary one, so what lands is
/// recorded in pkg-state and `pkg remove` sees it afterwards.
pub fn install(ctx: &Ctx, args: BundleInstallArgs) -> Result<(), Error> {
    // The keys that signed what this system already runs -- read before the
    // bundle, since a bundle must not get a say in what vouches for it.
    let known = match pkg_state::open_readonly(&ctx.state_root) {
        Ok(state) => crate::common::offline_pins::PinsFile::owners_of(state.list().map(|(_, m)| m)),
        Err(e) => {
            verbose::log(
                1,
                format!(
                    "trust: no installed state at {}: {e}",
                    ctx.state_root.display()
                ),
            );
            std::collections::BTreeMap::new()
        }
    };
    let trusted = super::offline::bundle_trust_keys(
        &args.trust_key,
        &args.trust_key_file,
        args.no_verify,
        known,
    )?;

    let f = File::open(&args.bundle).map_err(|e| Error::Io {
        path: args.bundle.clone(),
        source: e,
    })?;
    let p = verbose::phase(format!("read {}", args.bundle.display()));
    // Structure, digests and sizes are checked on construction.
    let reader = pkg_tar::read_bundle(f).map_err(|e| Error::Bundle(e.to_string()))?;
    let closure = reader.closure();
    p.done_with(format!(
        "{} manifest(s), {} payload(s)",
        closure.manifests.len(),
        closure.data_blobs.len()
    ));
    super::offline::verify_bundle(&closure.manifests, &trusted)?;

    // A bundle carries exactly one N-V-R per id by construction, so its own
    // manifests are an unambiguous index -- and, being complete manifests,
    // the ManifestSource the engine records into installed state.
    let mut index = RepoIndex::new();
    for m in &closure.manifests {
        index.insert(m.clone());
    }
    let goals = install_goals(&index, &args, ctx)?;
    if goals.is_empty() {
        super::install::print_nothing_to_do(ctx.json, "bundle carries nothing to install");
        return Ok(());
    }
    let store = BundleStore {
        blobs: closure.data_blobs,
    };
    super::upgrade::apply_goals_with(
        ctx,
        &index,
        &index,
        &store as &(dyn pkg_install::PayloadStore + Sync),
        goals,
        &super::upgrade::ApplyRun {
            dry_run: args.dry_run,
            force: args.force,
            keep_staged: args.keep_staged,
            // A bundle is already local. Prefetching would copy its bytes into the
            // staged cache only for reclaim to drop them again.
            prefetch: false,
            ..Default::default()
        },
    )
}

/// What to install out of a bundle.
///
/// By default its base names, each as the runtime content of that name -- the
/// `pkg install <name>` rule, so a bundle carrying `hello/bin`, `hello/debug`
/// and forty-six `hello/lang/*` installs the first and leaves the rest
/// carried but uninstalled. Every manifest states name and subpkg separately,
/// so the names come out of the bundle itself.
fn install_goals(idx: &RepoIndex, args: &BundleInstallArgs, ctx: &Ctx) -> Result<Vec<Goal>, Error> {
    if args.full_closure {
        return Ok(idx
            .ids()
            .map(|id| Goal::Install(PackageSpec::any(id.clone())))
            .collect());
    }
    let labels = [format!("the bundle {}", args.bundle.display())];
    if !args.spec.is_empty() {
        return expand_goals(idx, &args.spec, &labels, &ctx.include_subpkgs);
    }
    let names: std::collections::BTreeSet<&str> = idx.ids().map(|id| id.name.as_str()).collect();
    let specs: Vec<String> = names.into_iter().map(str::to_string).collect();
    expand_goals(idx, &specs, &labels, &ctx.include_subpkgs)
}

/// Where the roots are read from when `--closure` is omitted.
fn roots_dir(args: &BundleCreateArgs) -> Option<PathBuf> {
    args.tuf_dir
        .clone()
        .or_else(|| args.from_repo_dir.as_ref().map(|d| d.join("metadata")))
}

fn signing_key(args: &BundleCreateArgs) -> Result<(String, PrivateKey), Error> {
    match &args.sign_key {
        Some(path) => Ok((
            path.display().to_string(),
            super::keygen::read_key(path)?,
        )),
        None => {
            let (path, key) = super::keygen::load_build_key()?;
            Ok((path.display().to_string(), key))
        }
    }
}

/// The bundle's own TUF metadata, signed as the bundle is written: targets
/// listing every manifest it carries, then snapshot and timestamp over that.
///
/// Not the source repo's metadata copied in. A repo's targets.json names that
/// repo's current set, so a closure spanning a chain -- a local build plus its
/// libc from the distribution -- would travel with its dependencies unlisted,
/// and the repo a `bundle install` populates reads that list as its current
/// set, leaving them invisible. See docs/design/format.md.
///
/// The shape mirrors what repo-server rolls for a repo; the versions are 1
/// because a bundle is written once and never rolled forward.
fn sign_bundle_metadata(
    manifests: &[pkg_format::Manifest],
    key: PrivateKey,
) -> Result<TufSnapshot, Error> {
    let signer =
        pkg_tuf::Signer::new(key).map_err(|e| Error::Bundle(format!("TUF signer: {e}")))?;
    let mut targets = pkg_tuf::Targets::new(1, BUNDLE_EXPIRES.to_string());
    for m in manifests {
        let bytes = pkg_format::canonical_bytes(m);
        let mut hashes = std::collections::BTreeMap::new();
        hashes.insert(
            "sha256".to_string(),
            hex::encode(sha2::Sha256::digest(&bytes)),
        );
        targets.targets.insert(
            repo_layout::pkgs_target_key(
                &m.package.name,
                &m.package.subpkg,
                &m.package.version,
                u64::from(m.package.release),
                &m.package.arch,
            ),
            pkg_tuf::TargetFile {
                length: bytes.len() as u64,
                hashes,
                custom: None,
            },
        );
    }
    let targets = sign_role(&signer, targets)?;
    let mut snapshot = pkg_tuf::Snapshot::new(1, BUNDLE_EXPIRES.to_string());
    snapshot
        .meta
        .insert("targets.json".to_string(), meta_file(&targets));
    let snapshot = sign_role(&signer, snapshot)?;
    let mut timestamp = pkg_tuf::Timestamp::new(1, BUNDLE_EXPIRES.to_string());
    timestamp
        .meta
        .insert("snapshot.json".to_string(), meta_file(&snapshot));
    let timestamp = sign_role(&signer, timestamp)?;
    Ok(TufSnapshot {
        targets,
        snapshot,
        timestamp,
    })
}

/// A bundle is an archival artifact carried by hand, so its metadata does not
/// expire on a repo's cadence. Matches repo-server's far-future expiry.
const BUNDLE_EXPIRES: &str = "2099-01-01T00:00:00Z";

fn sign_role<T: pkg_tuf::Role>(signer: &pkg_tuf::Signer, role: T) -> Result<Vec<u8>, Error> {
    signer
        .sign_role(role)
        .and_then(|signed| signed.to_json_bytes())
        .map_err(|e| Error::Bundle(format!("sign bundle metadata: {e}")))
}

fn meta_file(bytes: &[u8]) -> pkg_tuf::MetaFile {
    let mut hashes = std::collections::BTreeMap::new();
    hashes.insert(
        "sha256".to_string(),
        hex::encode(sha2::Sha256::digest(bytes)),
    );
    pkg_tuf::MetaFile {
        version: 1,
        length: Some(bytes.len() as u64),
        hashes: Some(hashes),
    }
}

/// `--from-repo-dir`: the repo goes on top of the configured chain for this
/// one command, as a `path` drop-in with the highest priority would. Bundling
/// a `pkg build` output then needs no repos.d edit.
fn with_repo_dir_on_top(ctx: &Ctx, dir: &Path) -> Result<Ctx, Error> {
    if !ctx.repo_url.is_empty() {
        return Err(Error::InvalidArg(
            "--from-repo-dir adds to the configured repos and --repo-url replaces them; \
             use one or the other"
                .into(),
        ));
    }
    let dir = std::fs::canonicalize(dir).map_err(|source| Error::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut ctx = ctx.clone();
    let priority = ctx.configured.iter().map(|r| r.priority).max().unwrap_or(0) + 10;
    ctx.configured.insert(
        0,
        crate::common::repos::RepoConfig {
            name: FROM_REPO_DIR.to_string(),
            url: None,
            tuf_root: None,
            path: Some(dir),
            priority,
            enabled: true,
            consumes: Vec::new(),
            stream: None,
        },
    );
    Ok(ctx)
}

/// Exactly the packages named, at the build the chain currently offers, with
/// no transitive expansion.
///
/// The default, because a bundle of a `pkg build` output is "here is what I
/// built" -- expanding it drags the distro's libc in behind a 39 KB package.
/// `--full-closure` is for the bundle that has to install where none of its
/// dependencies exist.
fn named_only(idx: &RepoIndex, goals: &[Goal]) -> Result<pkg_resolve::Closure, Error> {
    let mut install = Vec::with_capacity(goals.len());
    for goal in goals {
        let Goal::Install(spec) = goal else { continue };
        let m = idx.candidates(&spec.id).first().ok_or_else(|| {
            Error::Resolve(format!(
                "{}/{} is not in the chain's current set",
                spec.id.name, spec.id.subpkg
            ))
        })?;
        install.push(pkg_resolve::Selected::from_manifest(m));
    }
    Ok(pkg_resolve::Closure {
        install,
        remove: Vec::new(),
        upgrade: Vec::new(),
    })
}

/// With no --closure the roots are everything the bundled repo ships now: the
/// current set its signed metadata names. That set is current.json -- history
/// is archive.json -- so a superseded build is never a root.
fn repo_roots(tuf_dir: &Path) -> Result<Vec<Root>, Error> {
    let path = tuf_dir.join("targets.json");
    let targets = std::fs::read(&path).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    let signed = pkg_tuf::Signed::<pkg_tuf::Targets>::parse(&targets)
        .map_err(|e| Error::Bundle(format!("{}: {e}", path.display())))?;
    // targets.json pins current.json and carries no pkg-meta of its own once
    // the repo has rolled under the split; before that it still carries them.
    let current_json = std::fs::read(tuf_dir.join("current.json")).ok();
    let current = pkg_tuf::current_set(&signed.signed, current_json.as_deref())
        .map_err(|e| Error::Bundle(format!("{}: {e}", path.display())))?;
    let roots: Vec<Root> = current
        .iter()
        .filter_map(|(k, tf)| {
            Some(Root {
                target: repo_layout::parse_pkgs_target_key(k)?,
                meta_sha256: tf.hashes.get("sha256")?.clone(),
            })
        })
        .collect();
    if roots.is_empty() {
        return Err(Error::Bundle(format!(
            "{} lists no packages, so there is nothing to bundle; name what to \
             bundle with --closure",
            path.display()
        )));
    }
    Ok(roots)
}

/// A root from targets.json names a build, so the chain must offer exactly
/// that build for it: the pkg-meta whose digest targets.json signs. A matching
/// N-V-R is not enough -- two repos routinely carry one N-V-R with different
/// bytes. When the chain offers another build, or none, the repo is not in the
/// chain or a higher repo shadows the name, and the bundle would carry somebody
/// else's build under this repo's metadata.
///
/// Checked against the current index before resolving: it offers the one build
/// per id a root goal resolves to, and checking first names the cause before
/// spec expansion trips over a subpkg the shadowing repo does not ship.
/// `idx` may be heads; the digest is over canonical bytes, so each candidate
/// is compared as the whole manifest `full` returns for it.
fn check_roots(
    roots: &[Root],
    idx: &RepoIndex,
    full: &dyn pkg_install::ManifestSource,
    tuf_dir: &Path,
) -> Result<(), Error> {
    let off: Vec<String> = roots
        .iter()
        .filter_map(|r| {
            let t = &r.target;
            let want = format!("{}/{} {}-{}", t.name, t.subpkg, t.version, t.release);
            let offered = idx.candidates(&PackageId::new(t.name.as_str(), t.subpkg.as_str()));
            if offered.iter().any(|m| {
                full.full(&pkg_resolve::Selected::from_manifest(m))
                    .is_some_and(|m| meta_sha256(&m) == r.meta_sha256)
            }) {
                return None;
            }
            match offered.first() {
                Some(m) => Some(format!(
                    "{want} (the chain resolves another build: {}-{})",
                    m.package.version, m.package.release
                )),
                None => Some(format!("{want} (the chain does not carry it)")),
            }
        })
        .collect();
    if off.is_empty() {
        return Ok(());
    }
    Err(Error::Bundle(format!(
        "the chain does not resolve the packages {} lists to those builds -- \
         configure that repo in repos.d, above the repos it builds on, or pass \
         --from-repo-dir: {}",
        tuf_dir.display(),
        off.join(", ")
    )))
}

/// Published pkg-meta bytes are the manifest's canonical form, so this is the
/// digest targets.json signs for it.
fn meta_sha256(m: &pkg_format::Manifest) -> String {
    hex::encode(sha2::Sha256::digest(pkg_format::canonical_bytes(m)))
}

pub(crate) fn read_tuf(dir: &Path) -> Result<TufSnapshot, Error> {
    let one = |name: &str| {
        let p = dir.join(name);
        std::fs::read(&p).map_err(|e| Error::Io {
            path: p.clone(),
            source: e,
        })
    };
    Ok(TufSnapshot {
        targets: one("targets.json")?,
        snapshot: one("snapshot.json")?,
        timestamp: one("timestamp.json")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
    };

    fn manifest(name: &str, subpkg: &str, version: &str, release: u32, payload: &str) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: payload.repeat(32),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: Vec::new(),
            },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    /// A repo metadata dir whose targets.json lists `entries`.
    fn tuf_dir(entries: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("targets.json"), targets_json(entries)).unwrap();
        dir
    }

    fn targets_json(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut t = pkg_tuf::Targets::new(1, "2099-01-01T00:00:00Z".to_string());
        for (k, sha) in entries {
            let mut hashes = std::collections::BTreeMap::new();
            hashes.insert("sha256".to_string(), sha.to_string());
            t.targets.insert(
                (*k).to_string(),
                pkg_tuf::TargetFile {
                    length: 0,
                    hashes,
                    custom: None,
                },
            );
        }
        pkg_tuf::Signed {
            signed: t,
            signatures: Vec::new(),
        }
        .to_json_bytes()
        .unwrap()
    }

    fn root_for(m: &Manifest, meta_sha256: String) -> Root {
        Root {
            target: PkgsTarget {
                name: m.package.name.clone(),
                subpkg: m.package.subpkg.clone(),
                version: m.package.version.clone(),
                release: m.package.release.to_string(),
                arch: m.package.arch.clone(),
            },
            meta_sha256,
        }
    }

    #[test]
    fn a_refused_closure_leaves_the_existing_bundle_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("b.pkgtar");
        std::fs::write(&out, b"a good bundle").unwrap();
        let mut data_blobs = std::collections::HashMap::new();
        data_blobs.insert([7u8; 32], b"nobody references this".to_vec());
        let closure = Closure { manifests: Vec::new(), data_blobs };
        let snapshot = TufSnapshot { targets: b"{}".to_vec(), snapshot: b"{}".to_vec(), timestamp: b"{}".to_vec() };
        let err = write_bundle_file(&out, &closure, &snapshot).unwrap_err();
        assert!(matches!(err, Error::Bundle(_)), "{err:?}");
        assert_eq!(std::fs::read(&out).unwrap(), b"a good bundle");
        let names: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    #[test]
    fn the_roots_are_every_pkg_meta_targets_json_lists() {
        let dir = tuf_dir(&[
            ("pkgs/which/bin/2.25/9/x86_64/pkg-meta", "aa"),
            ("pkgs/which/lang/de/2.25/9/noarch/pkg-meta", "bb"),
            ("metadata/provisional_pins.json", "cc"),
            ("archive.json", "dd"),
        ]);
        let roots = repo_roots(dir.path()).unwrap();
        let got: Vec<(String, &str)> = roots
            .iter()
            .map(|r| {
                (
                    format!("{}/{}", r.target.name, r.target.subpkg),
                    r.meta_sha256.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("which/bin".to_string(), "aa"),
                ("which/lang/de".to_string(), "bb")
            ]
        );
    }

    #[test]
    fn a_repo_that_ships_nothing_says_to_name_a_closure() {
        let dir = tuf_dir(&[("metadata/provisional_pins.json", "cc")]);
        let e = repo_roots(dir.path()).unwrap_err().to_string();
        assert!(e.contains("--closure"), "{e}");
    }

    // The bug this replaced: the source repo's targets.json was embedded, and
    // it lists that repo's current set -- so a bundle spanning a chain carried
    // its dependencies unlisted, and the repo a `bundle install` populated
    // could not see them.
    #[test]
    fn the_signed_metadata_lists_every_manifest_the_bundle_carries() {
        let ours = manifest("hello", "bin", "1.0", 1, "aa");
        let dep = manifest("glibc", "lib", "2.44", 2, "bb");
        let (_, key) = pkg_sign::generate();
        let snapshot = sign_bundle_metadata(&[ours.clone(), dep.clone()], key).unwrap();
        pkg_tuf::validate_snapshot(&snapshot.targets, &snapshot.snapshot, &snapshot.timestamp)
            .expect("a bundle's metadata must parse as the three roles");

        let targets = pkg_tuf::Signed::<pkg_tuf::Targets>::parse(&snapshot.targets).unwrap();
        let listed: Vec<&String> = targets.signed.targets.keys().collect();
        assert_eq!(
            listed,
            [
                "pkgs/glibc/lib/2.44/2/x86_64/pkg-meta",
                "pkgs/hello/bin/1.0/1/x86_64/pkg-meta"
            ]
        );
        let entry = &targets.signed.targets["pkgs/hello/bin/1.0/1/x86_64/pkg-meta"];
        assert_eq!(entry.hashes["sha256"], meta_sha256(&ours));
        assert_eq!(
            entry.length,
            pkg_format::canonical_bytes(&ours).len() as u64
        );
        assert_eq!(targets.signatures.len(), 1);

        // snapshot names targets, timestamp names snapshot, each by digest.
        let snap = pkg_tuf::Signed::<pkg_tuf::Snapshot>::parse(&snapshot.snapshot).unwrap();
        let meta = &snap.signed.meta["targets.json"];
        assert_eq!(
            meta.hashes.as_ref().unwrap()["sha256"],
            hex::encode(sha2::Sha256::digest(&snapshot.targets))
        );
        let ts = pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&snapshot.timestamp).unwrap();
        let meta = &ts.signed.meta["snapshot.json"];
        assert_eq!(
            meta.hashes.as_ref().unwrap()["sha256"],
            hex::encode(sha2::Sha256::digest(&snapshot.snapshot))
        );
    }

    #[test]
    fn a_root_must_be_the_build_the_repo_signed() {
        let ours = manifest("which", "bin", "2.25", 9, "d8");
        let root = [root_for(&ours, meta_sha256(&ours))];
        let idx = RepoIndex::from_manifests([ours.clone()]);
        assert!(check_roots(&root, &idx, &idx, Path::new("/r")).is_ok());

        // The same N-V-R from another repo, built to different bytes: the
        // case a version comparison waves through.
        let theirs = RepoIndex::from_manifests([manifest("which", "bin", "2.25", 9, "b3")]);
        let e = check_roots(&root, &theirs, &theirs, Path::new("/r"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("which/bin 2.25-9 (the chain resolves another build: 2.25-9)"),
            "{e}"
        );

        let e = check_roots(&root, &RepoIndex::new(), &RepoIndex::new(), Path::new("/r"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("which/bin 2.25-9 (the chain does not carry it)"),
            "{e}"
        );
    }

    #[test]
    fn named_only_takes_the_goals_and_nothing_else() {
        let app = manifest("app", "bin", "1.0", 1, "aa");
        let other = manifest("libdemo", "bin", "1.0", 1, "bb");
        let idx = RepoIndex::from_manifests([app, other]);
        let goal =
            |name: &str| Goal::Install(pkg_resolve::PackageSpec::any(PackageId::new(name, "bin")));

        let got = named_only(&idx, &[goal("app")]).unwrap();
        assert_eq!(got.install.len(), 1);
        assert_eq!(got.install[0].id, PackageId::new("app", "bin"));

        let e = named_only(&idx, &[goal("ghost")]).unwrap_err().to_string();
        assert!(e.contains("ghost/bin"), "{e}");
    }

    #[test]
    fn an_explicit_closure_has_no_roots_to_check() {
        assert!(check_roots(&[], &RepoIndex::new(), &RepoIndex::new(), Path::new("/r")).is_ok());
    }
}
