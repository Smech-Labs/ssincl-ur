//! `pkg offline` -- updating a system with no route to a repository.
//!
//! Three legs of one round trip, specified in
//! [`docs/design/offline-update.md`](../../../docs/design/offline-update.md):
//!
//! 1. `export-pins` on the air-gapped system (A) writes what it has.
//! 2. `bundle-create` on a connected system (C) turns that into a delta bundle.
//! 3. `upgrade` on A applies it.
//!
//! The hostname stamped into both file names is operator convenience. It is
//! never parsed and never compared: a bundle applies because its contents
//! verify, not because its name matches.
//!
//! ### Why this is not `pkg bundle create --closure` plus `pkg upgrade`
//!
//! It is the same primitives, but neither end knows what the other has, and
//! that is the whole problem. `pkg upgrade` holds a package whose name no repo
//! in the chain pins. Extract a delta bundle into A's repository and every
//! *unchanged* package on the system becomes held -- hundreds of them,
//! indistinguishable in the output from one that genuinely lost its pin. The
//! pins file is what lets C compute a delta at all, and knowing which names the
//! bundle speaks for is what lets A leave the rest alone instead of reporting
//! them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};
use pkg_sign::PublicKey;

use crate::cli::{OfflineBundleCreateArgs, OfflineExportPinsArgs, OfflineUpgradeArgs};
use crate::cmd::{Ctx, Error};
use crate::common::offline_pins::PinsFile;
use crate::common::store::BundleStore;
use crate::common::{chain, payload_store_for, progress, units, verbose};

// ---------------------------------------------------------------- leg 1: A

pub fn export_pins(ctx: &Ctx, args: OfflineExportPinsArgs) -> Result<(), Error> {
    // Read-only, so this works unprivileged: an inventory is not a change.
    let state = pkg_state::open_readonly(&ctx.state_root)
        .map_err(Error::from)?;
    let hostname = args
        .hostname
        .map(|h| crate::common::offline_pins::sanitize(&h))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(crate::common::offline_pins::hostname);

    let pins = PinsFile::from_installed(
        hostname.clone(),
        chain_names(ctx),
        crate::common::offline_pins::exported_epoch(),
        state.list().map(|(_, m)| m),
    );
    if pins.installed.is_empty() {
        return Err(Error::Offline(format!(
            "{} holds no installed packages; there is nothing to export",
            ctx.state_root.display()
        )));
    }

    let path = export_path(args.output.as_deref(), &hostname);
    // Replaced by rename, never written through: root may run this in a
    // directory where someone else planted a link at the default name.
    let target = if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        path.clone()
    } else {
        Path::new(".").join(&path)
    };
    repo_layout::atomic_write(&target, pins.to_toml()?.as_bytes()).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;

    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "path": path.display().to_string(),
                "hostname": hostname,
                "packages": pins.names().len(),
                "subpkgs": pins.installed.len(),
            })
        );
        return Ok(());
    }
    println!(
        "wrote {} ({} package(s), {} subpkg(s))",
        path.display(),
        pins.names().len(),
        pins.installed.len()
    );
    Ok(())
}

/// A directory argument (existing, or written with a trailing separator) names
/// the destination directory; anything else is the file itself. No argument
/// means the current directory, so the common case is a bare command.
fn export_path(output: Option<&Path>, hostname: &str) -> PathBuf {
    let default_name = format!("{hostname}.pins.toml");
    match output {
        None => PathBuf::from(default_name),
        Some(p) if p.is_dir() || p.as_os_str().to_string_lossy().ends_with('/') => {
            p.join(default_name)
        }
        Some(p) => p.to_path_buf(),
    }
}

// ---------------------------------------------------------------- leg 2: C

pub fn bundle_create(ctx: &Ctx, args: OfflineBundleCreateArgs) -> Result<(), Error> {
    let pins = PinsFile::read(&args.pins)?;
    warn_on_chain_mismatch(ctx, &pins);

    let chain = crate::common::build_chain(ctx, args.provisional, crate::common::repo::Facet::Resolve)?;
    let p = verbose::phase(format!("converge {} name(s)", pins.names().len()));
    let (goals, held) = converge_goals(&chain, &pins);
    p.done_with(format!("{} goal(s), {} held", goals.len(), held.len()));
    report_held(&held, ctx.json);

    let repo_idx = chain.shadowed_index();
    let p = verbose::phase("resolve closure");
    // No installed state to resolve against, so the closure is complete: a
    // dependency the air-gapped system has never seen arrives as an ordinary
    // member instead of having to be inferred. This is also why nothing here
    // has to reconstruct that system's manifests or pay for a history index.
    let closure = pkg_resolve::Resolver::from_repo(&repo_idx)
        .resolve(&goals)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    p.done_with(format!("{} package(s)", closure.install.len()));

    let ship = delta_names(&closure.install, &pins);
    let selected: Vec<&Selected> = closure
        .install
        .iter()
        .filter(|s| ship.contains(s.id.name.as_str()))
        .collect();
    verbose::log(
        1,
        format!(
            "delta: {} name(s) of {} move, {} subpkg(s) to ship",
            ship.len(),
            pins.names().len(),
            selected.len()
        ),
    );

    if selected.is_empty() {
        report_empty(ctx, &pins);
        return Ok(());
    }

    let p = verbose::phase(format!("collect {} payload(s)", selected.len()));
    let shipped = pkg_resolve::Closure {
        install: selected.iter().map(|s| (*s).clone()).collect(),
        remove: Vec::new(),
        upgrade: Vec::new(),
    };
    let full_idx = super::compose::closure_index(ctx, &repo_idx, &shipped, &[])?;
    let (manifests, data_blobs) = collect(ctx, &full_idx, &selected)?;
    p.done_with(format!("{} payload(s)", data_blobs.len()));
    warn_on_unknown_signer(&manifests, &pins);
    let bytes: u64 = data_blobs.values().map(|b| b.len() as u64).sum();

    let snapshot = super::bundle::read_tuf(&args.tuf_dir)?;
    let out_path = bundle_path(&args, &pins.hostname);
    super::bundle::write_bundle_file(
        &out_path,
        &pkg_tar::Closure { manifests, data_blobs },
        &snapshot,
    )?;

    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "path": out_path.display().to_string(),
                "hostname": pins.hostname,
                "packages": ship.len(),
                "subpkgs": selected.len(),
                "bytes": bytes,
                "held": held,
            })
        );
        return Ok(());
    }
    println!(
        "wrote {} ({} package(s), {} subpkg(s), {})",
        out_path.display(),
        ship.len(),
        selected.len(),
        units::bytes(bytes)
    );
    Ok(())
}

/// Converge what the air-gapped system actually has onto what the chain pins
/// for it. Returns the goals plus the names no repo in the chain answers for.
///
/// One goal per installed `(name, subpkg)`, mirroring `pkg upgrade` exactly.
/// Expanding each name to the chain's full subpkg set instead looks harmless
/// and is not: `coreutils` carries `dev`, `doc`, `man`, `lang`, `debug` and
/// `source` beside `bin` and `lib`, and none of them are on a running system
/// that never asked for them. On the dogfood VM that turned 211 installed
/// subpkgs into 2166 goals and a 1.9 GiB bundle, nine tenths of it artifacts
/// the receiving side would refuse to install anyway -- `pkg upgrade` never
/// installs a fresh subpkg, so a `dev` the system does not have is not
/// something an upgrade could ever land.
///
/// A subpkg the pinned build no longer carries gets no goal. It is not held
/// either: the name is answered for, and the receiving side works out the
/// removal from the bundle's own pins.
fn converge_goals(chain: &chain::RepoChain, pins: &PinsFile) -> (Vec<Goal>, Vec<String>) {
    let mut goals = Vec::new();
    let mut held: BTreeSet<String> = BTreeSet::new();
    for e in &pins.installed {
        // Empty means the chain cannot answer for the name at all, which is a
        // reason to hold. A name it answers for that merely lacks this subpkg
        // is the shed case just below.
        if chain.subpkgs_of(&e.name).is_empty() {
            held.insert(e.name.clone());
            continue;
        }
        let id = PackageId::new(e.name.clone(), e.subpkg.clone());
        if let Some(pinned) = chain.pinned(&id) {
            goals.push(Goal::Converge(Selected::from_manifest(pinned)));
        }
    }
    (goals, held.into_iter().collect())
}

/// Names whose payload digest or label moved: a same-bytes release bump is a
/// relabel the receiver must make. Every resolved subpkg of such a name ships:
/// the receiver pins from the bundle's contents and would remove an unchanged
/// sibling left out.
fn delta_names<'a>(selected: &'a [Selected], pins: &PinsFile) -> BTreeSet<&'a str> {
    let have = pins.by_id();
    let mut ship = BTreeSet::new();
    for s in selected {
        let moved = match have.get(&(s.id.name.as_str(), s.id.subpkg.as_str())) {
            None => true,
            Some(e) => e.sha256 != s.digest || e.version != s.version || e.release != s.release,
        };
        if moved {
            ship.insert(s.id.name.as_str());
        }
    }
    ship
}

/// What goes into a `.pkgtar`: the manifests, and every blob they reference.
type PayloadBlobs = HashMap<[u8; 32], Vec<u8>>;
type BundleContents = (Vec<Manifest>, PayloadBlobs);

/// Manifests plus their payload bytes, for the selected set.
pub(crate) fn collect(
    ctx: &Ctx,
    repo_idx: &pkg_resolve::RepoIndex,
    selected: &[&Selected],
) -> Result<BundleContents, Error> {
    let store = payload_store_for(ctx)?;
    progress::expect_closure(repo_idx, selected.iter().copied());
    let mut manifests = Vec::with_capacity(selected.len());
    let mut data_blobs: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    for s in selected {
        verbose::log(3, format!("bundle + {}/{} {}", s.id.name, s.id.subpkg, s.nvr()));
        // Version *and* release: two builds of one version coexist in a store,
        // and matching on version alone puts the wrong build's payload in the
        // bundle.
        let m = repo_idx
            .candidates(&s.id)
            .iter()
            .find(|m| m.package.version == s.version && m.package.release == s.release)
            .cloned()
            .ok_or_else(|| {
                Error::Resolve(format!(
                    "selected {}/{} {} missing from repo index",
                    s.id.name,
                    s.id.subpkg,
                    s.nvr()
                ))
            })?;
        let key = digest_key(&m.payload.sha256)?;
        let payload_err = |e: std::io::Error| {
            Error::Bundle(format!(
                "payload {} for {}/{} {}-{}: {e}",
                m.payload.sha256, m.package.name, m.package.subpkg, m.package.version, m.package.release
            ))
        };
        let mut reader = store.open(&m.payload.sha256).map_err(payload_err)?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).map_err(payload_err)?;
        drop(reader);
        data_blobs.insert(key, bytes);
        manifests.push(m);
    }
    Ok((manifests, data_blobs))
}

fn digest_key(sha256: &str) -> Result<[u8; 32], Error> {
    hex::decode(sha256)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        .ok_or_else(|| Error::Bundle(format!("not a payload digest: {sha256}")))
}

fn bundle_path(args: &OfflineBundleCreateArgs, hostname: &str) -> PathBuf {
    if let Some(p) = &args.output {
        return p.clone();
    }
    let dir = args.output_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    // The hostname reaches a path, so it goes through the same sanitizer that
    // produced it -- a pins file is a hand-edited text file, and the field is
    // whatever someone typed.
    let stem = crate::common::offline_pins::sanitize(hostname);
    let stem = if stem.is_empty() { "unknown".to_string() } else { stem };
    dir.join(format!("{stem}.pkgtar"))
}

/// The names of the repos this host configures, or nothing.
///
/// Deliberately not [`crate::common::repo_labels`], which falls back to the
/// bare `--repo` directory path. A path is not a chain name, and an air-gapped
/// system normally configures no repos at all -- recording its local directory
/// would make every bundle build warn about a mismatch that is not one.
pub(crate) fn chain_names(ctx: &Ctx) -> Vec<String> {
    if !ctx.configured.is_empty() {
        return ctx.configured.iter().map(|r| r.name.clone()).collect();
    }
    ctx.repo_url.clone()
}

/// Which repos the two ends follow. Advisory: a bundle built from a chain the
/// air-gapped system does not follow is a real operator mistake worth naming,
/// but which repos this host configures is this host's business and the bundle
/// is internally consistent either way.
///
/// Silent unless both ends name a chain: comparing a named chain against a
/// system that configures none says nothing.
fn warn_on_chain_mismatch(ctx: &Ctx, pins: &PinsFile) {
    let here = chain_names(ctx);
    if pins.repos.is_empty() || here.is_empty() {
        return;
    }
    if here != pins.repos {
        eprintln!(
            "warning: {} follows [{}]; this host resolves against [{}]. \
             The bundle will carry what this chain pins.",
            pins.hostname,
            pins.repos.join(", "),
            here.join(", ")
        );
    }
}

/// Say so when this bundle is signed by a key the receiving system has never
/// seen, because that bundle will be refused on arrival.
///
/// The receiving side trusts the keys that signed its own installed packages;
/// the pins file carries a copy of that set, which is exactly enough to
/// predict the refusal here -- on the connected host, where a rotated key can
/// still be handed over deliberately, instead of after the media has been
/// walked across.
///
/// A warning, never a refusal: the copy came over untrusted media, so it is
/// evidence about what will happen, not a trust decision. An empty list means
/// an older pins file with nothing to say.
fn warn_on_unknown_signer(manifests: &[Manifest], pins: &PinsFile) {
    if pins.trust_keys.is_empty() {
        return;
    }
    let known: BTreeSet<&str> = pins.trust_keys.iter().map(String::as_str).collect();
    let unknown: BTreeSet<&str> = manifests
        .iter()
        .map(|m| m.signature.public_key.as_str())
        .filter(|k| !known.contains(k))
        .collect();
    if unknown.is_empty() {
        return;
    }
    let short: Vec<&str> = unknown.iter().map(|k| &k[..16.min(k.len())]).collect();
    eprintln!(
        "warning: {} of this bundle's manifests are signed by {} key(s) {} has \
         never installed from ({}). It will refuse them unless that host is \
         given the key: pkg offline upgrade --trust-key <hex>.",
        manifests
            .iter()
            .filter(|m| !known.contains(m.signature.public_key.as_str()))
            .count(),
        unknown.len(),
        pins.hostname,
        short.join(", ")
    );
}

fn report_held(held: &[String], json: bool) {
    if held.is_empty() || json {
        return;
    }
    println!(
        "{} package(s) held -- no repo in this chain pins them: {}",
        held.len(),
        held.join(", ")
    );
}

fn report_empty(ctx: &Ctx, pins: &PinsFile) {
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "path": serde_json::Value::Null,
                "hostname": pins.hostname,
                "packages": 0,
                "subpkgs": 0,
                "bytes": 0,
            })
        );
        return;
    }
    // Writing a bundle that does nothing is a worse way to say this.
    println!(
        "{} is already current against this chain; no bundle written",
        pins.hostname
    );
}

// ---------------------------------------------------------------- leg 3: A

pub fn upgrade(ctx: &Ctx, args: OfflineUpgradeArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(Error::from)?;
    let installed = crate::common::subpkg::installed_ids(&state);
    // The keys that signed what this system already runs. Deriving them here
    // rather than reading them back out of the pins file is the whole trick:
    // the file crosses untrusted media, this does not.
    let known = crate::common::offline_pins::PinsFile::owners_of(state.list().map(|(_, m)| m));
    let running: BTreeMap<PackageId, (String, u32)> = state
        .list()
        .map(|(_, m)| {
            (
                PackageId::new(m.package.name.clone(), m.package.subpkg.clone()),
                (m.package.version.clone(), m.package.release),
            )
        })
        .collect();
    drop(state);

    let trusted = bundle_trust_keys(&args.trust, known)?;
    let (index, data_blobs) = open_verified_bundle(&args.bundle, &trusted)?;
    // The bundle carries exactly one N-V-R per id by construction, so pins
    // derived from its own contents are unambiguous and nothing extra has to
    // travel inside it.
    let pins = chain::pins_from_index(&index);
    let chain = chain::RepoChain::new(vec![chain::ChainRepo {
        name: "offline".to_string(),
        index,
        pins,
        sets: Default::default(),
        // An offline bundle carries no repo metadata, so no stream.
        stream: None,
        incomplete: Default::default(),
    }]);

    let (goals, untouched) = converge_installed(&chain, installed.iter());
    verbose::log(
        1,
        format!(
            "bundle speaks for {} of {} installed subpkg(s); {untouched} left alone",
            installed.len() - untouched,
            installed.len()
        ),
    );
    if goals.is_empty() {
        super::install::print_nothing_to_do(
            ctx.json,
            "bundle names nothing this system has installed; nothing to do",
        );
        return Ok(());
    }

    warn_downgrades(&goals, &running);

    let repo_idx = chain.shadowed_index();
    let store = BundleStore { blobs: data_blobs };
    // `held` is zero by construction: a name the bundle does not carry is
    // unchanged, not orphaned, and saying otherwise restates the exact failure
    // this command exists to avoid.
    // Offline: the index carries full manifests and is its own source, since
    // there is nothing to go back to for the rest.
    super::upgrade::apply_goals_with(
        ctx,
        &repo_idx,
        &repo_idx,
        &store as &(dyn PayloadStore + Sync),
        goals,
        &super::upgrade::ApplyRun {
            dry_run: args.dry_run,
            force: args.force,
            keep_staged: args.keep_staged,
            // Offline by definition: the bytes are on disk already.
            prefetch: false,
            kind: "offline-apply",
            ..Default::default()
        },
    )
}

/// Say so when a bundle takes a package back to an older build. A bundle
/// carries no freshness of its own, so replaying an old one validly signed by
/// a trusted key is a downgrade the operator should see before it applies
/// (docs/design/offline-update.md accepts the replay; it does not hide it).
fn warn_downgrades(goals: &[Goal], running: &BTreeMap<PackageId, (String, u32)>) {
    for g in goals {
        let Goal::Converge(sel) = g else { continue };
        let Some((version, release)) = running.get(&sel.id) else { continue };
        let older = pkg_resolve::vercmp(&sel.version, version)
            .then(sel.release.cmp(release))
            .is_lt();
        if older {
            eprintln!(
                "warning: {} goes back from {version}-{release} to {}-{}: \
                 the bundle carries an older build than this system runs",
                sel.id, sel.version, sel.release
            );
        }
    }
}

/// Goals for the installed packages the bundle speaks for. Returns the goals
/// plus how many installed subpkgs the bundle says nothing about.
///
/// A name the bundle does not carry is left alone: absence from a delta means
/// unchanged. A name it carries but this system has not installed is not a goal
/// either -- it is there because something converging onto it requires it, and
/// arrives as a dependency. `pkg upgrade` never installs a fresh name, and
/// neither does this.
fn converge_installed<'a, I>(chain: &chain::RepoChain, installed: I) -> (Vec<Goal>, usize)
where
    I: IntoIterator<Item = &'a PackageId>,
{
    let mut goals = Vec::new();
    let mut untouched = 0usize;
    for id in installed {
        if chain.subpkgs_of(&id.name).is_empty() {
            untouched += 1;
            continue;
        }
        match chain.pinned(id) {
            Some(pinned) => goals.push(Goal::Converge(Selected::from_manifest(pinned))),
            // The bundle carries this name but not this subpkg. Because a
            // bundle is name-complete by construction, that means the pinned
            // build sheds it.
            None => goals.push(Goal::Remove(id.clone())),
        }
    }
    (goals, untouched)
}

/// What a hand-carried bundle's manifests may be signed by: an operator key for
/// anything, an installed key only for the names it signs (docs/design/offline-update.md).
pub(crate) struct BundleTrust {
    explicit: BTreeSet<String>,
    owners: BTreeMap<String, BTreeSet<String>>,
    no_verify: bool,
}

/// The same rule for any hand-carried bundle, whichever command applies it:
/// `pkg offline upgrade` converging a system, or `pkg bundle install`
/// installing one. Shared so the two cannot drift into trusting differently.
pub(crate) fn bundle_trust_keys(
    args: &crate::cli::BundleTrustArgs,
    owners: BTreeMap<String, BTreeSet<String>>,
) -> Result<BundleTrust, Error> {
    let mut hex_keys = args.trust_key.clone();
    for path in &args.trust_key_file {
        hex_keys.extend(crate::common::signers::read_key_file(path)?);
    }
    if args.no_verify {
        if !hex_keys.is_empty() {
            return Err(Error::InvalidArg(
                "--no-verify with a trust key given: say one or the other".into(),
            ));
        }
        eprintln!(
            "warning: --no-verify: applying an unverified bundle. Nothing vouches \
             for these manifests -- a bundle crosses an air gap with no TUF \
             transport behind it."
        );
        return Ok(BundleTrust { explicit: BTreeSet::new(), owners, no_verify: true });
    }
    let hex_keys = crate::common::signers::canonical_keys(&hex_keys, Error::Offline)?;
    if hex_keys.is_empty() && owners.is_empty() {
        return Err(Error::InvalidArg(
            "nothing to verify against: this system has no installed packages to \
             learn a signing key from, so pass --trust-key <hex> or \
             --trust-key-file <path>. A bundle crosses an air gap with no TUF \
             transport to vouch for it, which makes the manifest signature the \
             only trust left on this path; --no-verify skips the check \
             deliberately."
                .into(),
        ));
    }
    verbose::log(
        1,
        format!(
            "trust: {} key(s) from installed state, each for its own names; {} given",
            owners.len(),
            hex_keys.len()
        ),
    );
    Ok(BundleTrust { explicit: hex_keys.into_iter().collect(), owners, no_verify: false })
}

/// Read a bundle, check its structure and that `trust` vouches for every
/// manifest, and index it. A bundle carries exactly one N-V-R per id by
/// construction, so its own manifests are an unambiguous index -- and, being
/// complete manifests, the ManifestSource the engine records into state.
pub(crate) fn open_verified_bundle(
    path: &std::path::Path,
    trust: &BundleTrust,
) -> Result<(pkg_resolve::RepoIndex, PayloadBlobs), Error> {
    let io = |source| Error::Io { path: path.to_path_buf(), source };
    // Before the open, so a FIFO with no writer is refused instead of
    // blocking; after it, so what was opened is what was checked.
    let not_a_file = || {
        Error::Bundle(format!(
            "{} is not a regular file; copy the bundle to a file first: its size bounds how far it may expand",
            path.display()
        ))
    };
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(not_a_file());
    }
    let f = std::fs::File::open(path).map_err(io)?;
    let md = f.metadata().map_err(io)?;
    if !md.is_file() {
        return Err(not_a_file());
    }
    let len = md.len();
    let p = verbose::phase(format!("read {}", path.display()));
    // Everything is buffered before a signature is checked, so the caps must
    // follow the file, not the format's 64 GiB ceiling: a few KiB of zstd
    // otherwise expand to gigabytes of zeroes under their honest hashes. The
    // payloads are zstd already, so an honest bundle barely expands; the
    // margin covers its metadata.
    let cap = len.saturating_mul(4).saturating_add(256 << 20);
    let defaults = pkg_tar::ReadOptions::default();
    let options = pkg_tar::ReadOptions {
        max_entry_bytes: defaults.max_entry_bytes.min(cap),
        max_total_bytes: defaults.max_total_bytes.min(cap),
        ..defaults
    };
    // Structure, digests and sizes are checked on construction.
    let reader =
        pkg_tar::read_bundle_with(f, &options).map_err(|e| Error::Bundle(e.to_string()))?;
    let closure = reader.closure();
    p.done_with(format!(
        "{} manifest(s), {} payload(s)",
        closure.manifests.len(),
        closure.data_blobs.len()
    ));
    verify_bundle(&closure.manifests, trust)?;
    let mut index = pkg_resolve::RepoIndex::new();
    for m in &closure.manifests {
        index.insert(m.clone());
    }
    Ok((index, closure.data_blobs))
}

/// Every manifest must carry a valid signature by a key trusted for its name,
/// before anything is planned. A failure names the artifact and the key.
pub(crate) fn verify_bundle(manifests: &[Manifest], trust: &BundleTrust) -> Result<(), Error> {
    if trust.no_verify {
        return Ok(());
    }
    let p = verbose::phase(format!("verify {} manifest(s)", manifests.len()));
    let owned_anywhere = |name: &str| trust.owners.values().any(|names| names.contains(name));
    for m in manifests {
        let who = format!(
            "{}/{} {}-{}",
            m.package.name, m.package.subpkg, m.package.version, m.package.release
        );
        let key_hex = &m.signature.public_key;
        let key = pkg_sign::decode_pubkey(key_hex)
            .map_err(|e| Error::Offline(format!("{who}: unreadable signing key: {e}")))?;
        let sig = pkg_sign::Signature::from_hex(&m.signature.value)
            .map_err(|e| Error::Offline(format!("{who}: unreadable signature: {e}")))?;
        pkg_sign::verify(&key, m, &sig)
            .map_err(|e| Error::Offline(format!("{who}: signature INVALID: {e}")))?;
        if trust.explicit.contains(key_hex) {
            continue;
        }
        let owned = trust.owners.get(key_hex);
        if owned.is_some_and(|names| names.contains(&m.package.name)) {
            continue;
        }
        let vouched = owned.is_some_and(|names| {
            !owned_anywhere(&m.package.name)
                && manifests
                    .iter()
                    .any(|o| &o.signature.public_key == key_hex && names.contains(&o.package.name))
        });
        if vouched {
            continue;
        }
        let short = &key_hex[..16.min(key_hex.len())];
        return Err(Error::Offline(match owned {
            Some(_) => format!(
                "{who} is signed by {short}, which this system does not trust for {}; \
                 pass --trust-key {key_hex} to accept it",
                m.package.name
            ),
            None => format!(
                "{who} is signed by {short}, which signs nothing installed here; \
                 pass --trust-key {key_hex} to accept it"
            ),
        }));
    }
    p.done_with(format!("{} ok", manifests.len()));
    Ok(())
}

/// Every manifest must verify under at least one trusted key, before anything
/// is planned. A failure names the artifact, since "the bundle is bad" is not
/// something an operator can act on.
pub(crate) fn verify_manifests(
    manifests: &[Manifest],
    trusted: &[PublicKey],
) -> Result<(), Error> {
    if trusted.is_empty() {
        return Ok(());
    }
    let p = verbose::phase(format!("verify {} manifest(s)", manifests.len()));
    // The algorithm is not re-checked here: pkg-format refuses any manifest
    // whose signature is not ed25519 at parse time, which the bundle reader
    // goes through, so a foreign algorithm never reaches this loop.
    for m in manifests {
        let sig = pkg_sign::Signature::from_hex(&m.signature.value).map_err(|e| {
            Error::Offline(format!(
                "{}/{} {}-{}: unreadable signature: {e}",
                m.package.name, m.package.subpkg, m.package.version, m.package.release
            ))
        })?;
        if !trusted.iter().any(|k| pkg_sign::verify(k, m, &sig).is_ok()) {
            return Err(Error::Offline(format!(
                "{}/{} {}-{} is not signed by any trusted key (signed by {})",
                m.package.name,
                m.package.subpkg,
                m.package.version,
                m.package.release,
                &m.signature.public_key[..16.min(m.signature.public_key.len())]
            )));
        }
    }
    p.done_with(format!("{} ok", manifests.len()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F2 (review 2026-10-27): a FIFO or device has st_size 0, so its
    /// expansion cap fell to 256 MiB and a large bundle failed partway with
    /// a size error that named nothing.
    #[test]
    fn a_bundle_that_is_not_a_regular_file_is_refused_up_front() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("bundle");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600), 0)
            .unwrap();
        let trust = BundleTrust { explicit: BTreeSet::new(), owners: BTreeMap::new(), no_verify: true };
        for path in [fifo.as_path(), Path::new("/dev/null"), tmp.path()] {
            match open_verified_bundle(path, &trust) {
                Err(Error::Bundle(m)) => assert!(m.contains("is not a regular file"), "{m}"),
                Err(e) => panic!("{}: {e}", path.display()),
                Ok(_) => panic!("{}: opened", path.display()),
            }
        }
    }

    #[test]
    fn export_path_treats_a_directory_as_one_and_a_file_as_one() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            export_path(Some(tmp.path()), "airgap-1"),
            tmp.path().join("airgap-1.pins.toml")
        );
        assert_eq!(
            export_path(Some(Path::new("out/")), "airgap-1"),
            PathBuf::from("out/airgap-1.pins.toml")
        );
        assert_eq!(
            export_path(Some(Path::new("somewhere.toml")), "airgap-1"),
            PathBuf::from("somewhere.toml")
        );
        assert_eq!(export_path(None, "airgap-1"), PathBuf::from("airgap-1.pins.toml"));
    }

    fn args_with(output: Option<&str>, dir: Option<&str>) -> OfflineBundleCreateArgs {
        OfflineBundleCreateArgs {
            pins: PathBuf::from("x.pins.toml"),
            output: output.map(PathBuf::from),
            output_dir: dir.map(PathBuf::from),
            tuf_dir: PathBuf::from("tuf"),
            provisional: false,
        }
    }

    #[test]
    fn bundle_path_prefers_output_then_dir_then_cwd() {
        assert_eq!(
            bundle_path(&args_with(Some("/tmp/x.pkgtar"), Some("/other")), "h"),
            PathBuf::from("/tmp/x.pkgtar")
        );
        assert_eq!(
            bundle_path(&args_with(None, Some("/media")), "airgap-1"),
            PathBuf::from("/media/airgap-1.pkgtar")
        );
        assert_eq!(
            bundle_path(&args_with(None, None), "airgap-1"),
            PathBuf::from("./airgap-1.pkgtar")
        );
    }

    /// The hostname in a pins file is whatever someone typed into a text file,
    /// and it reaches a path.
    #[test]
    fn bundle_path_defuses_a_hostile_hostname() {
        assert_eq!(
            bundle_path(&args_with(None, Some("/media")), "../../etc/cron.d/x"),
            PathBuf::from("/media/etc-cron.d-x.pkgtar")
        );
        assert_eq!(
            bundle_path(&args_with(None, Some("/media")), "..."),
            PathBuf::from("/media/unknown.pkgtar")
        );
    }

    fn sel(name: &str, subpkg: &str, version: &str, release: u32, digest: &str) -> Selected {
        Selected::new(PackageId::new(name, subpkg), version, release, digest)
    }

    fn pins_of(entries: &[(&str, &str, &str, u32, &str)]) -> PinsFile {
        PinsFile {
            schema: crate::common::offline_pins::SCHEMA,
            hostname: "h".into(),
            generated: String::new(),
            arch: "x86_64".into(),
            repos: Vec::new(),
            trust_keys: Vec::new(),
            installed: entries
                .iter()
                .map(|(n, s, v, r, d)| crate::common::offline_pins::Entry {
                    name: (*n).into(),
                    subpkg: (*s).into(),
                    version: (*v).into(),
                    release: *r,
                    sha256: (*d).into(),
                })
                .collect(),
        }
    }

    const A: &str = "aa";
    const B: &str = "bb";

    fn d(seed: &str) -> String {
        seed.repeat(32)
    }

    #[test]
    fn an_unchanged_name_is_not_shipped() {
        let pins = pins_of(&[("coreutils", "bin", "9.11", 3, &d(A))]);
        let selected = [sel("coreutils", "bin", "9.11", 3, &d(A))];
        assert!(delta_names(&selected, &pins).is_empty());
    }

    #[test]
    fn a_release_bump_with_different_bytes_ships() {
        let pins = pins_of(&[("coreutils", "bin", "9.11", 3, &d(A))]);
        let selected = [sel("coreutils", "bin", "9.11", 4, &d(B))];
        assert_eq!(delta_names(&selected, &pins), ["coreutils"].into_iter().collect());
    }

    /// A release bump that reproduced byte-identically is still a move: the
    /// receiving side's resolver relabels a same-digest goal, and a label
    /// left behind strands a sibling's `=<version>` require. ncurses 6.6-19
    /// -> 6.6-20 was skipped here and left an air-gapped machine offered an
    /// update no bundle would carry.
    #[test]
    fn a_release_bump_that_reproduced_identical_bytes_ships() {
        let pins = pins_of(&[("ncurses", "lib", "6.6", 19, &d(A))]);
        let selected = [sel("ncurses", "lib", "6.6", 20, &d(A))];
        assert_eq!(delta_names(&selected, &pins), ["ncurses"].into_iter().collect());
    }

    #[test]
    fn a_version_bump_that_reproduced_identical_bytes_ships() {
        let pins = pins_of(&[("tzdata", "data", "2026c", 1, &d(A))]);
        let selected = [sel("tzdata", "data", "2026d", 1, &d(A))];
        assert_eq!(delta_names(&selected, &pins), ["tzdata"].into_iter().collect());
    }

    /// ... but a byte-identical sibling still rides along when something else
    /// under the same name genuinely moved, or the receiver would read the
    /// bundle's pin as a build that sheds it.
    #[test]
    fn a_reproduced_sibling_still_ships_when_the_name_moves() {
        let pins = pins_of(&[
            ("shadow", "bin", "4.20.0", 1, &d(A)),
            ("shadow", "data", "4.20.0", 1, &d(B)),
        ]);
        let selected = [
            sel("shadow", "bin", "4.20.2", 1, &d("cc")),
            sel("shadow", "data", "4.20.2", 1, &d(B)),
        ];
        let ship = delta_names(&selected, &pins);
        assert_eq!(ship, ["shadow"].into_iter().collect());
        assert_eq!(
            selected.iter().filter(|s| ship.contains(s.id.name.as_str())).count(),
            2
        );
    }

    /// Convergence is identity against the pinned bytes, so a rebuild that kept
    /// its N-V-R but changed its payload is real work. An N-V-R comparison
    /// alone would call this current and skip it forever.
    #[test]
    fn a_same_nvr_rebuild_with_different_bytes_ships() {
        let pins = pins_of(&[("coreutils", "bin", "9.11", 3, &d(A))]);
        let selected = [sel("coreutils", "bin", "9.11", 3, &d(B))];
        assert_eq!(delta_names(&selected, &pins), ["coreutils"].into_iter().collect());
    }

    /// The delta decides per name, so an untouched sibling subpkg rides along.
    /// Shipping only the moved subpkg would make the bundle pin a build that
    /// carries only it, and the receiving side would remove the sibling.
    #[test]
    fn a_moved_name_ships_its_unchanged_siblings_too() {
        let pins = pins_of(&[
            ("coreutils", "bin", "9.11", 3, &d(A)),
            ("coreutils", "lib", "9.11", 3, &d(B)),
        ]);
        let selected = [
            sel("coreutils", "bin", "9.11", 4, &d("cc")),
            sel("coreutils", "lib", "9.11", 4, &d(B)),
        ];
        let ship = delta_names(&selected, &pins);
        assert_eq!(ship, ["coreutils"].into_iter().collect());
        // and both subpkgs pass the filter the caller applies with it
        assert_eq!(
            selected.iter().filter(|s| ship.contains(s.id.name.as_str())).count(),
            2
        );
    }

    #[test]
    fn a_name_the_system_does_not_have_ships() {
        let pins = pins_of(&[("coreutils", "bin", "9.11", 3, &d(A))]);
        let selected = [
            sel("coreutils", "bin", "9.11", 3, &d(A)),
            sel("libnew", "lib", "1.0", 1, &d(B)),
        ];
        assert_eq!(delta_names(&selected, &pins), ["libnew"].into_iter().collect());
    }

    /// A subpkg the pinned build gained is a move for the whole name.
    #[test]
    fn a_gained_subpkg_ships_the_name() {
        let pins = pins_of(&[("util-linux", "bin", "2.42", 8, &d(A))]);
        let selected = [
            sel("util-linux", "bin", "2.42", 8, &d(A)),
            sel("util-linux", "lib", "2.42", 8, &d(B)),
        ];
        assert_eq!(delta_names(&selected, &pins), ["util-linux"].into_iter().collect());
    }

    fn trust_args(keys: &[&str], no_verify: bool) -> crate::cli::BundleTrustArgs {
        crate::cli::BundleTrustArgs {
            trust_key: keys.iter().map(|k| k.to_string()).collect(),
            trust_key_file: Vec::new(),
            no_verify,
        }
    }

    fn key_hex() -> String {
        pkg_sign::encode_pubkey(&pkg_sign::generate().0)
    }

    fn owners(pairs: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        pairs
            .iter()
            .map(|(k, names)| ((*k).to_string(), names.iter().map(|n| n.to_string()).collect()))
            .collect()
    }

    #[test]
    fn an_operator_key_is_trusted_for_everything_this_run() {
        let rotated = key_hex();
        let t = bundle_trust_keys(&trust_args(&[&rotated], false), BTreeMap::new()).expect("ok");
        assert!(t.explicit.contains(&rotated));
    }

    /// A bare system has no state to learn from, so there is nothing to
    /// verify against and it has to stop and ask.
    #[test]
    fn a_system_with_no_state_and_no_key_is_refused_with_a_reason() {
        let Err(e) = bundle_trust_keys(&trust_args(&[], false), BTreeMap::new()) else {
            panic!("nothing to verify against must be refused");
        };
        let msg = format!("{e}");
        assert!(msg.contains("--trust-key"), "{msg}");
        assert!(msg.contains("no installed packages"), "{msg}");
    }

    #[test]
    fn no_verify_and_a_trust_key_together_are_refused() {
        let args = trust_args(&["00".repeat(32).as_str()], true);
        assert!(bundle_trust_keys(&args, BTreeMap::new()).is_err());
    }

    #[test]
    fn a_malformed_trust_key_is_refused_by_name() {
        let e = bundle_trust_keys(&trust_args(&["zz"], false), BTreeMap::new()).err().unwrap();
        assert!(e.to_string().contains("trust key zz"), "{e}");
    }

    /// --no-verify discards even the keys the state would have supplied.
    #[test]
    fn no_verify_accepts_anything() {
        let t = bundle_trust_keys(&trust_args(&[], true), owners(&[(&key_hex(), &["x"])])).unwrap();
        assert!(verify_bundle(&[signed_by("glibc", &pkg_sign::generate().1)], &t).is_ok());
    }

    fn signed_by(name: &str, sk: &pkg_sign::PrivateKey) -> Manifest {
        let mut m = Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: "lib".into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Default::default(),
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: Default::default(),
            license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: pkg_format::Signature {
                algorithm: "ed25519".into(),
                public_key: pkg_sign::encode_pubkey(&sk.public_key()),
                value: String::new(),
            },
        };
        m.signature.value = pkg_sign::sign(sk, &m).to_hex();
        m
    }

    /// Base signs glibc here, Common signs firefox.
    fn two_repos() -> (pkg_sign::PrivateKey, pkg_sign::PrivateKey, BTreeMap<String, BTreeSet<String>>) {
        let (base, common) = (pkg_sign::generate().1, pkg_sign::generate().1);
        let o = owners(&[
            (&pkg_sign::encode_pubkey(&base.public_key()), &["glibc"]),
            (&pkg_sign::encode_pubkey(&common.public_key()), &["firefox"]),
        ]);
        (base, common, o)
    }

    #[test]
    fn a_key_is_trusted_only_for_the_names_it_signs_here() {
        let (base, common, o) = two_repos();
        let t = bundle_trust_keys(&trust_args(&[], false), o.clone()).unwrap();
        assert!(verify_bundle(&[signed_by("glibc", &base)], &t).is_ok());
        let e = verify_bundle(&[signed_by("glibc", &common)], &t).unwrap_err().to_string();
        assert!(e.contains("does not trust for glibc"), "{e}");

        let common_hex = pkg_sign::encode_pubkey(&common.public_key());
        let t = bundle_trust_keys(&trust_args(&[&common_hex], false), o).unwrap();
        assert!(verify_bundle(&[signed_by("glibc", &common)], &t).is_ok());
    }

    /// A key typed or pasted in upper case is the same key, and a manifest
    /// carries it in lower case.
    #[test]
    fn an_upper_case_key_file_vouches_like_the_key_it_names() {
        let sk = pkg_sign::generate().1;
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("rotated.keys");
        std::fs::write(&file, pkg_sign::encode_pubkey(&sk.public_key()).to_uppercase()).unwrap();
        let args = crate::cli::BundleTrustArgs {
            trust_key: Vec::new(),
            trust_key_file: vec![file],
            no_verify: false,
        };
        let t = bundle_trust_keys(&args, BTreeMap::new()).unwrap();
        assert!(verify_bundle(&[signed_by("glibc", &sk)], &t).is_ok());
    }

    #[test]
    fn a_new_name_rides_with_names_its_signer_is_trusted_for() {
        let (base, _, o) = two_repos();
        let t = bundle_trust_keys(&trust_args(&[], false), o).unwrap();
        let with_glibc = [signed_by("glibc", &base), signed_by("libnew", &base)];
        assert!(verify_bundle(&with_glibc, &t).is_ok());
        let alone = [signed_by("libnew", &base)];
        assert!(verify_bundle(&alone, &t).is_err());
        let stranger = [signed_by("libnew", &pkg_sign::generate().1)];
        let e = verify_bundle(&stranger, &t).unwrap_err().to_string();
        assert!(e.contains("signs nothing installed here"), "{e}");
    }

    #[test]
    fn a_tampered_manifest_is_refused_whoever_it_claims() {
        let (base, _, o) = two_repos();
        let t = bundle_trust_keys(&trust_args(&[], false), o).unwrap();
        let mut m = signed_by("glibc", &base);
        m.package.release = 2;
        let e = verify_bundle(&[m], &t).unwrap_err().to_string();
        assert!(e.contains("signature INVALID"), "{e}");
    }
}
