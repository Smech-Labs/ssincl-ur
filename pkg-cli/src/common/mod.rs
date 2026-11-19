pub mod cache;
pub mod chain;
pub mod chain_keys;
pub mod collapse;
pub mod composition_toml;
pub mod config;
pub mod confirm;
pub mod depgraph;
pub mod full_manifests;
pub mod glob;
pub mod history;
pub mod index_cache;
pub mod index_codec;
pub mod local_pins;
pub mod min_pkg;
pub mod offline_pins;
pub mod pins;
pub mod progress;
pub mod repo;
pub mod repos;
pub mod root_passphrase;
pub mod roots;
pub mod sets;
pub mod signers;
pub mod store;
pub mod subpkg;
pub mod triggers;
pub mod trust_state;
pub mod units;
pub mod upgrade_target;
pub mod userns;
pub mod verbose;

use pkg_install::PayloadStore;

use crate::cmd::{Ctx, Error};

/// Build the payload-store backend for `ctx`.
///
/// - `ctx.repo_url` non-empty -> [`store::MultiHttpStore`] holding one
///   [`pkg_fetch_blob::HttpStore`] per URL, each fetching blobs over HTTP
///   via the canonical `<base>/data/<sha[:2]>/<sha[2:4]>/<sha>` layout;
///   `open` tries each repo in turn. A single URL is the same single-repo
///   fetch as before.
/// - `ctx.repo_url` empty -> [`store::FilesystemStore`]
///   reading from `ctx.payload_dir` (canonical layout under
///   `<dir>/data/...` or flat `<dir>/<sha>.pkg-data` fallback).
/// - a configured chain with both `path` and `url` repos ->
///   [`store::MixedStore`], the local dirs first, then the URLs.
///
/// pkg-install consumes both as `&dyn PayloadStore`; the caller
/// boxes the chosen variant so the engine doesn't care which
/// transport landed the bytes.
pub fn payload_store_for(ctx: &Ctx) -> Result<Box<dyn PayloadStore + Sync>, Error> {
    staged_over(ctx, payload_store_uncached(ctx)?)
}

/// [`payload_store_for`] with every network fetch kept in `cache`, for
/// `pkg build`; `None` keeps nothing. Local repo dirs are read in place and
/// never copied, so only the remote half is wrapped.
pub fn payload_store_for_build(
    ctx: &Ctx,
    cache: Option<std::path::PathBuf>,
) -> Result<Box<dyn PayloadStore + Sync>, Error> {
    let Some(dir) = cache else {
        return payload_store_for(ctx);
    };
    let inner = payload_store_with(ctx, |remote| {
        Box::new(store::WriteThroughStore {
            cache: store::FilesystemStore { dir },
            inner: remote,
        })
    })?;
    staged_over(ctx, inner)
}

fn staged_over(
    ctx: &Ctx,
    inner: Box<dyn PayloadStore + Sync>,
) -> Result<Box<dyn PayloadStore + Sync>, Error> {
    // Blobs staged by `pkg stage-update` short-circuit the fetch. The
    // directory only exists if something deliberately populated it, so this
    // costs one stat on the miss path and nothing otherwise.
    let staged = cache::blobs_dir(&ctx.state_root);
    if staged.is_dir() {
        return Ok(Box::new(store::StagedStore {
            staged: store::FilesystemStore { dir: staged },
            fallback: inner,
        }));
    }
    Ok(inner)
}

/// The store without the staged-blob layer: what actually reaches the repo.
/// `stage-update` populates the cache and so must not read from it.
pub fn payload_store_uncached(ctx: &Ctx) -> Result<Box<dyn PayloadStore + Sync>, Error> {
    payload_store_with(ctx, |remote| Box::new(remote))
}

type RemoteStore = Box<dyn PayloadStore + Sync>;

fn payload_store_with(
    ctx: &Ctx,
    wrap: impl FnOnce(store::MultiHttpStore) -> RemoteStore,
) -> Result<Box<dyn PayloadStore + Sync>, Error> {
    let urls = blob_urls(ctx);
    if urls.is_empty() {
        // Every configured local repo, in chain order, not just the first: a
        // closure resolved across a chain has payloads in each of them.
        let dirs = local_payload_dirs(ctx);
        if dirs.len() > 1 {
            return Ok(Box::new(store::MultiFsStore {
                stores: dirs
                    .into_iter()
                    .map(|dir| store::FilesystemStore { dir })
                    .collect(),
            }));
        }
        return Ok(Box::new(store::FilesystemStore {
            dir: local_payload_dir(ctx),
        }));
    }
    let mut stores = Vec::with_capacity(urls.len());
    for url in urls {
        let store = pkg_fetch_blob::HttpStore::new(url.clone())
            .map_err(|e| Error::InvalidArg(e.to_string()))?;
        stores.push((url, store));
    }
    let remote = wrap(store::MultiHttpStore { stores });
    // `--repo-url` overrides the configured set, so this only ever sees the
    // local repos of a configured chain that also has remote ones.
    let dirs = local_payload_dirs(ctx);
    if !ctx.repo_url.is_empty() || dirs.is_empty() {
        return Ok(remote);
    }
    Ok(Box::new(store::MixedStore {
        local: store::MultiFsStore {
            stores: dirs
                .into_iter()
                .map(|dir| store::FilesystemStore { dir })
                .collect(),
        },
        remote,
    }))
}

/// Human labels for the repos a lookup searches, for error messages -- the
/// explicit `--repo-url`s, else the configured repo names, else the single
/// local `--repo` path. Cheap: no I/O, no chain build.
pub fn repo_labels(ctx: &Ctx) -> Vec<String> {
    if !ctx.repo_url.is_empty() {
        return ctx.repo_url.clone();
    }
    if !ctx.configured.is_empty() {
        return ctx.configured.iter().map(|r| r.name.clone()).collect();
    }
    vec![ctx.repo_dir.display().to_string()]
}

/// Blob-fetch URLs in chain order: explicit flags first, else whatever the
/// configured repos declare.
fn blob_urls(ctx: &Ctx) -> Vec<String> {
    if !ctx.repo_url.is_empty() {
        return ctx.repo_url.clone();
    }
    ctx.configured
        .iter()
        .filter_map(|r| r.url.clone())
        .collect()
}

/// Every configured local repo path, in chain order. Empty when none are
/// configured, in which case the single `--payload-dir` applies.
fn local_payload_dirs(ctx: &Ctx) -> Vec<std::path::PathBuf> {
    ctx.configured
        .iter()
        .filter_map(|r| r.path.clone())
        .collect()
}

fn local_payload_dir(ctx: &Ctx) -> std::path::PathBuf {
    ctx.configured
        .iter()
        .find_map(|r| r.path.clone())
        .unwrap_or_else(|| ctx.payload_dir.clone())
}

/// Refuse `name=version` in an artifact's selection.
///
/// `install` accepts a pinned version, and should: an operator asking for a
/// specific build of something on a running system is a real request, served
/// by the archived builds of that name.
///
/// Building an artifact is not that. An image, slice, OCI layer or bundle is
/// composed from the *current* set -- the one its consumer will resolve
/// against -- and that index carries at most one N-V-R per id. A pin can
/// therefore only ever name the version already current (in which case it says
/// nothing) or one that is not (in which case it fails to resolve, with an
/// error about a missing package rather than about the pin). Neither is
/// useful, and the second is actively misleading.
///
/// Rejected by name here rather than left to fail downstream, so the message
/// says what is actually wrong.
pub fn reject_version_pins(specs: &[String]) -> Result<(), Error> {
    let pinned: Vec<&String> = specs.iter().filter(|s| s.contains('=')).collect();
    if pinned.is_empty() {
        return Ok(());
    }
    Err(Error::InvalidArg(format!(
        "version-pinned spec(s) in a composition selection: {}. \
         An artifact is composed from the repo's current set, so a pin can \
         only restate what is already current or name something the current \
         set does not carry. Drop the version; use `pkg install name=version` \
         if you mean to pin on a running system.",
        pinned
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

/// The repo's current index (pins, then the targets pointer, then
/// sole-or-refuse) for artifact builds, which must match what their consumer
/// will resolve and never take history.
pub fn current_index(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    // A configured chain answers this itself, with name-level shadowing and
    // each repo's own pin map -- the same path the interactive commands take.
    if !ctx.configured.is_empty() {
        // compose and bundle create, the callers, build what another system
        // installs: an image or bundle missing what this pkg cannot read is
        // the partial upgrade, made somewhere else.
        let chain = build_chain(ctx, false, facet)?;
        NeedsNewer::of_chain(ctx, &chain).refuse()?;
        return Ok(chain.into_shadowed_index());
    }
    let loaded = interp_answerable(
        facet,
        |f| repo::load_current_tiered(&ctx.repo_dir, false, f),
        |l| vec![&l.index],
    )?;
    if !loaded.ambiguous.is_empty() {
        let detail = loaded
            .ambiguous
            .iter()
            .map(|(id, nvrs)| format!("{}/{} at {}", id.name, id.subpkg, nvrs.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(Error::InvalidArg(format!(
            "{} publishes no current pointer and holds several builds of: {detail}. \
             Build from a repo with metadata/pins.json or metadata/targets.json, \
             or remove the stale builds -- picking one by version is what the \
             pointer discipline forbids.",
            ctx.repo_dir.display()
        )));
    }
    Ok(loaded.index)
}

/// The shadowed repo index `ctx` resolves against: the repo chain, or the bare `--repo` directory.
pub fn repo_index_for(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    interp_answerable(facet, |f| repo_index_uncheck(ctx, f), |idx| vec![idx])
}

/// A current-only repo index plus any pointerless ambiguity (see
/// [`repo::load_current`]). The remote/TUF and misconfiguration arms never
/// carry ambiguity -- the signed pointer is authoritative there -- so
/// `ambiguous` is empty for them.
pub struct CurrentRepo {
    pub index: pkg_resolve::RepoIndex,
    pub ambiguous: std::collections::BTreeMap<pkg_resolve::PackageId, Vec<String>>,
    /// Names the chain publishes in a manifest schema this pkg cannot read
    /// ([`chain::RepoChain::needs_newer_pkg`]); the index holds only part of
    /// each, so none may be installed from it.
    pub needs_newer: NeedsNewer,
}

/// Like [`repo_index_for`], but also surfaces the packages a pointerless
/// local repo holds at several coexisting N-V-Rs. Commands that resolve a
/// default (unversioned) package feed each requested id through
/// [`refuse_ambiguous`] so an ambiguous name fails loudly instead of being
/// silently maxed. Identical index to [`repo_index_for`] for every path.
pub fn current_repo(ctx: &Ctx, facet: repo::Facet) -> Result<CurrentRepo, Error> {
    if is_bare_local(ctx) {
        let p = verbose::phase(format!("repo local {} (current)", ctx.repo_dir.display()));
        let l = interp_answerable(
            facet,
            |f| repo::load_current(&ctx.repo_dir, f),
            |l| vec![&l.index],
        )?;
        p.done_with(index_detail(&l.index));
        return Ok(CurrentRepo {
            index: l.index,
            ambiguous: l.ambiguous,
            needs_newer: Default::default(),
        });
    }
    // Chain-backed: per-repo pins and name-level shadowing. Every command
    // resolves against the same view -- install and search reading a
    // different repo set from upgrade is how `pkg install` ended up looking
    // at an empty /var/lib/pkg/repo while repos.d was configured.
    let chain = build_chain(ctx, false, facet)?;
    let needs_newer = NeedsNewer::of_chain(ctx, &chain);
    Ok(CurrentRepo {
        index: chain.into_shadowed_index(),
        ambiguous: std::collections::BTreeMap::new(),
        needs_newer,
    })
}

/// No repo flags and no configured repos: the single local `--repo` dir.
fn is_bare_local(ctx: &Ctx) -> bool {
    ctx.repo_url.is_empty() && ctx.tuf_root.is_empty() && ctx.configured.is_empty()
}

/// Refuse loudly when `id` has no current pointer and several N-V-Rs
/// coexist on disk (see [`CurrentRepo`]). A no-op for an unambiguous or
/// pointer-backed repo.
pub fn refuse_ambiguous(cr: &CurrentRepo, id: &pkg_resolve::PackageId) -> Result<(), Error> {
    if let Some(versions) = cr.ambiguous.get(id) {
        return Err(Error::AmbiguousCurrent {
            name: id.name.clone(),
            subpkg: id.subpkg.clone(),
            count: versions.len(),
            versions: versions.join(", "),
        });
    }
    Ok(())
}

/// The current index plus every build `archive.json` lists for `names`, for
/// an explicit `name=version`, which may name a superseded N-V-R.
///
/// Scoped to the names on purpose. Folding all of history in was one GET per
/// archived pkg-meta -- 38,293 against Common -- to answer for a handful of
/// packages. Everything else resolves against the current set, so a pinned
/// old build whose requires only an old dependency satisfies fails to
/// resolve rather than silently pulling that dependency back too.
///
/// A bare local `--repo` does the same from disk: its current set, plus every
/// build of `names` on disk, with the current set's ambiguity kept.
pub fn repo_index_for_history(
    ctx: &Ctx,
    facet: repo::Facet,
    names: &std::collections::BTreeSet<String>,
) -> Result<CurrentRepo, Error> {
    interp_answerable(facet, |f| history_index(ctx, f, names), |cr| vec![&cr.index])
}

/// The `-v` outcome detail for a built index: how much it can answer for.
fn index_detail(idx: &pkg_resolve::RepoIndex) -> String {
    format!(
        "{} ids, {} manifest(s)",
        idx.ids().count(),
        idx.manifests().count()
    )
}

fn repo_index_uncheck(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    if !is_bare_local(ctx) {
        return Ok(build_chain(ctx, false, facet)?.into_shadowed_index());
    }
    // The single seam every bare-local command passes through, so "which
    // index did we build, and what did it cost" is instrumented once here.
    let p = verbose::phase(format!("repo local {} (current)", ctx.repo_dir.display()));
    let idx = repo::load_current(&ctx.repo_dir, facet)?.index;
    p.done_with(index_detail(&idx));
    Ok(idx)
}

/// Build the ordered [`chain::RepoChain`] the client resolves against: each
/// repo kept separate, highest precedence first, carrying its own pin map.
///
/// Sources, in order of precedence:
/// - `--repo-url` / `--tuf-root` pairs, in the order given
/// - `/etc/pkg/repos.d`, ordered by consume edges then priority
/// - the single local `--repo` directory
pub fn build_chain(
    ctx: &Ctx,
    provisional: bool,
    facet: repo::Facet,
) -> Result<chain::RepoChain, Error> {
    let chain = interp_answerable(
        facet,
        |f| build_chain_inner(ctx, provisional, f),
        |c| c.repos.iter().map(|r| &r.index).collect(),
    )?;
    // After the local pins, so a pin on pkg is named as what stands in the way.
    let chain = local_pins::on_top(ctx, chain, facet)?;
    NeedsNewer::of_chain(ctx, &chain).report(ctx.json);
    Ok(chain)
}

/// What the chain publishes that this pkg cannot read, and whether a pkg
/// other than this one is published to read it. Without one, "upgrade pkg"
/// is advice that goes nowhere, so the wording changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NeedsNewer {
    pub names: std::collections::BTreeMap<String, u32>,
    /// The repos publishing them, named so a third-party repo holding every
    /// update back can be found and parked.
    pub repos: std::collections::BTreeSet<String>,
    pub pkg_published: bool,
    /// pkg is held by a local pin, which has to go before it can move.
    pub pkg_pinned: bool,
    /// Set when a repo's `min_pkg` is above this pkg: the stop rule's second
    /// reason.
    pub floor: Option<Floor>,
}

/// A `min_pkg` this pkg is below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Floor {
    pub min: min_pkg::PkgVersion,
    pub running: min_pkg::PkgVersion,
    /// The repos stating it.
    pub repos: std::collections::BTreeSet<String>,
    /// The chain pins a pkg at or above it.
    pub published: bool,
}

impl Floor {
    /// `Some` when the chain's floor is above this pkg. `pinned_pkg` is the
    /// version the repos pin pkg at.
    pub fn below(
        floor: Option<(min_pkg::PkgVersion, std::collections::BTreeSet<String>)>,
        pinned_pkg: Option<&str>,
    ) -> Option<Self> {
        let (min, repos) = floor?;
        let running = min_pkg::running();
        (running < min).then(|| Self {
            min,
            running,
            repos,
            published: pinned_pkg.and_then(min_pkg::PkgVersion::parse_leading).is_some_and(|v| v >= min),
        })
    }
}

impl NeedsNewer {
    /// From the full chain: `pkg_published` when the chain pins a `pkg/bin`
    /// whose payload is not the installed one.
    /// A local pin on pkg does not hide a published one: the repos answer
    /// that, and the pin is reported as what stands in the way.
    pub fn of_chain(ctx: &Ctx, chain: &chain::RepoChain) -> Self {
        let names = chain.needs_newer_pkg();
        let id = pkg_resolve::PackageId::new("pkg", "bin");
        let floor = Floor::below(chain.min_pkg(), chain.pinned_in_repos(&id).map(|m| m.package.version.as_str()));
        if names.is_empty() && floor.is_none() {
            return Self::default();
        }
        let published = chain.pinned_in_repos(&id).map(|m| m.payload.sha256.clone());
        let installed = pkg_state::open_readonly(&ctx.state_root).ok().and_then(|s| {
            s.list()
                .find(|(id, _)| id.name == "pkg" && id.subpkg == "bin")
                .map(|(_, m)| m.payload.sha256.clone())
        });
        Self {
            names,
            repos: chain.needs_newer_repos(),
            pkg_published: published.is_some() && published != installed,
            pkg_pinned: chain.winner("pkg").is_some_and(|r| r.name == local_pins::CHAIN_NAME),
            floor,
        }
    }

    /// Whether the stop rule stands: a name this pkg cannot read, or a floor
    /// above it.
    pub fn blocks(&self) -> bool {
        !self.names.is_empty() || self.floor.is_some()
    }

    /// Whether upgrading pkg would get past the stop: a floor is only met by a
    /// pkg published at or above it.
    pub fn pkg_can_unblock(&self) -> bool {
        self.pkg_published && self.floor.as_ref().is_none_or(|f| f.published)
    }

    fn floor_fix(&self, f: &Floor) -> String {
        match (f.published, self.pkg_pinned) {
            (true, true) => "a local pin holds pkg: run: sudo pkg unpin pkg, then: sudo pkg upgrade pkg".into(),
            (true, false) => "run: sudo pkg upgrade pkg".into(),
            (false, _) => format!("no pkg {} or later is published yet", f.min),
        }
    }

    /// The floor's line, or nothing when this pkg meets it.
    pub fn floor_line(&self) -> Option<String> {
        let f = self.floor.as_ref()?;
        Some(format!(
            "needs pkg {} or later (this is {}) [{}] -- {}",
            f.min,
            f.running,
            f.repos.iter().map(String::as_str).collect::<Vec<_>>().join(", "),
            self.floor_fix(f)
        ))
    }

    fn schema(&self) -> Option<u32> {
        self.names.values().max().copied()
    }

    fn list(&self) -> String {
        self.names.keys().map(String::as_str).collect::<Vec<_>>().join(", ")
    }

    fn repo_list(&self) -> String {
        self.repos.iter().map(String::as_str).collect::<Vec<_>>().join(", ")
    }

    fn fix(&self, schema: u32) -> String {
        match (self.pkg_published, self.pkg_pinned) {
            (true, true) => "a local pin holds pkg: run: sudo pkg unpin pkg, then: sudo pkg upgrade pkg".into(),
            (true, false) => "run: sudo pkg upgrade pkg".into(),
            (false, _) => format!("no pkg that reads schema {schema} is published yet"),
        }
    }

    /// The one line naming every such package, or nothing when there is none.
    pub fn line(&self) -> Option<String> {
        let schema = self.schema()?;
        Some(format!(
            "needs a newer pkg (schema {schema}, this pkg reads {}): {} [{}] -- {}",
            pkg_format::SCHEMA,
            self.list(),
            self.repo_list(),
            self.fix(schema)
        ))
    }

    /// [`Self::line`] on stderr, once per process: a command that builds the
    /// chain twice, or undoes a transaction through `pkg rollback`, says it once.
    pub fn report(&self, json: bool) {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if json {
            return;
        }
        let lines: Vec<String> = self.line().into_iter().chain(self.floor_line()).collect();
        if !lines.is_empty() && !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
            for line in lines {
                crate::common::progress::eprint_line(format_args!("{line}"));
            }
        }
    }

    /// Refuse a command that would install or upgrade from the chain while it
    /// publishes anything this pkg cannot read. Working around those names
    /// would be a partial upgrade: a binary moved onto a library left behind.
    /// Upgrading pkg is the way forward, never a subset.
    pub fn refuse(&self) -> Result<(), Error> {
        let Some(schema) = self.schema() else {
            return self.refuse_floor();
        };
        let fix = if self.pkg_published {
            let fix = self.fix(schema);
            let mut c = fix.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or(fix)
        } else {
            format!("No pkg that reads schema {schema} is published yet, so nothing can be upgraded until one is")
        };
        Err(Error::Resolve(format!(
            "{} package(s) in the configured repos are published in a manifest schema newer than this \
             pkg reads (schema {schema}, this pkg reads up to {}): {}, from {}; nothing was changed. {fix}. \
             Parking a repo (sudo pkg repo disable <name>) stops it from holding back the others.",
            self.names.len(),
            pkg_format::SCHEMA,
            self.list(),
            self.repo_list()
        )))
    }
}

impl NeedsNewer {
    fn refuse_floor(&self) -> Result<(), Error> {
        let Some(f) = &self.floor else {
            return Ok(());
        };
        let fix = if f.published {
            let fix = self.floor_fix(f);
            let mut c = fix.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or(fix)
        } else {
            format!("No pkg {} or later is published yet, so nothing can be upgraded until one is", f.min)
        };
        Err(Error::Resolve(format!(
            "the configured repos need pkg {} or later to plan from them, and this is pkg {} ({}); \
             nothing was changed. {fix}.",
            f.min,
            f.running,
            f.repos.iter().map(String::as_str).collect::<Vec<_>>().join(", ")
        )))
    }
}

/// Set by an in-process undo: the builds it restores are the ones just
/// replaced, so which older builds a repo has evicted is not the operator's
/// concern there.
pub(crate) static HUSH_HISTORY_NOTES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `names` scope a command to `pkg` itself: the one upgrade allowed
/// while [`NeedsNewer::refuse`] refuses the rest.
pub fn is_self_upgrade(names: &[String]) -> bool {
    !names.is_empty() && names.iter().all(|n| n == "pkg" || n.starts_with("pkg/"))
}

/// For a self-upgrade: refuse when `pkg` itself cannot be read, and return
/// the names its plan must not touch.
pub fn self_upgrade_guard(
    chain: &chain::RepoChain,
) -> Result<std::collections::BTreeMap<String, u32>, Error> {
    if let Some(schema) = chain.needs_schema("pkg") {
        return Err(Error::Resolve(format!(
            "pkg itself is published in manifest schema {schema}, newer than this pkg reads (up to {}); \
             this pkg cannot upgrade itself. Install a newer pkg by hand",
            pkg_format::SCHEMA
        )));
    }
    Ok(chain.needs_newer_pkg())
}

/// Build at `facet`, and build again at [`repo::Facet::Full`] if the result
/// carries an `interp:` require the resolve facet cannot answer.
///
/// Every index builder goes through here rather than each checking for
/// itself. The bare-local arms of [`current_repo`] and [`current_index`]
/// originally did not check at all, so `pkg install`
/// against a plain `--repo` directory refused an interpreter shipped outside
/// the bindirs -- the one path with no signed metadata is the one most likely
/// to be pointed at a hand-built repo.
fn interp_answerable<T>(
    facet: repo::Facet,
    build: impl Fn(repo::Facet) -> Result<T, Error>,
    indexes: impl Fn(&T) -> Vec<&pkg_resolve::RepoIndex>,
) -> Result<T, Error> {
    let built = build(facet)?;
    if facet != repo::Facet::Resolve {
        return Ok(built);
    }
    let unanswerable: std::collections::BTreeSet<String> = indexes(&built)
        .into_iter()
        .flat_map(repo::interp_beyond_bindirs)
        .collect();
    if unanswerable.is_empty() {
        return Ok(built);
    }
    let unanswerable: Vec<String> = unanswerable.into_iter().collect();
    verbose::log(1, interp_fallback_note(&unanswerable));
    build(repo::Facet::Full)
}

/// A resolve-facet index elides the file entries outside the canonical PATH
/// dirs, so an absolute `interp:` require naming one of them has no provider
/// it can see. Rebuild rather than answer wrongly. Nothing in the published
/// chain does this today; the fallback is what keeps that from becoming a
/// silent correctness assumption.
fn interp_fallback_note(unanswerable: &[String]) -> String {
    format!(
        "interp require(s) outside /usr/bin and /usr/sbin ({}); \
         rebuilding with full file lists",
        unanswerable.join(", ")
    )
}

fn build_chain_inner(
    ctx: &Ctx,
    provisional: bool,
    facet: repo::Facet,
) -> Result<chain::RepoChain, Error> {
    if ctx.repo_url.is_empty() && !ctx.tuf_root.is_empty() {
        return Err(Error::InvalidArg(
            "--tuf-root is set but --repo-url is not; \
             the trust root only applies to a remote repo"
                .into(),
        ));
    }
    if !ctx.repo_url.is_empty() {
        if ctx.repo_url.len() != ctx.tuf_root.len() {
            return Err(Error::InvalidArg(format!(
                "{} --repo-url but {} --tuf-root; each --repo-url needs a \
                 positionally-paired --tuf-root",
                ctx.repo_url.len(),
                ctx.tuf_root.len()
            )));
        }
        let mut repos = Vec::new();
        for (url, root) in ctx.repo_url.iter().zip(&ctx.tuf_root) {
            repos.push(remote_chain_repo(url.clone(), url, root, facet)?.0);
        }
        return Ok(chain::RepoChain::new(repos));
    }

    if !ctx.configured.is_empty() {
        // Independent trust roots and metadata, so the repos load in parallel;
        // results keep `configured` order.
        let one = |cfg: &repos::RepoConfig| -> Result<(chain::ChainRepo, Vec<String>), Error> {
            match (&cfg.url, &cfg.path) {
                (Some(url), _) => {
                    let root = cfg.tuf_root.as_ref().ok_or_else(|| {
                        Error::InvalidArg(format!("repo {} has url but no tuf_root", cfg.name))
                    })?;
                    remote_chain_repo(cfg.name.clone(), url, root, facet)
                }
                (None, Some(path)) => local_chain_repo(cfg.name.clone(), path, provisional, facet),
                (None, None) => Err(Error::InvalidArg(format!(
                    "repo {} has neither url nor path",
                    cfg.name
                ))),
            }
        };
        let results: Vec<Result<(chain::ChainRepo, Vec<String>), Error>> =
            if ctx.configured.len() < 2 {
                ctx.configured.iter().map(&one).collect()
            } else {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = ctx
                        .configured
                        .iter()
                        .map(|cfg| scope.spawn(|| one(cfg)))
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("chain worker panicked"))
                        .collect()
                })
            };
        // First error wins, in configured order, so the message does not
        // depend on which thread finished first.
        let mut built: Vec<(chain::ChainRepo, Vec<String>)> = Vec::with_capacity(results.len());
        for r in results {
            built.push(r?);
        }

        // Re-order using each repo's OWN attested edge where it publishes one.
        // The repos know their layering; the local config is a fallback for
        // repos that do not declare it, and must not override a repo that does.
        let configured_names: std::collections::BTreeSet<&str> =
            ctx.configured.iter().map(|c| c.name.as_str()).collect();
        let mut cfgs = ctx.configured.clone();
        for cfg in &mut cfgs {
            if let Some((_, attested)) = built.iter().find(|(r, _)| r.name == cfg.name) {
                if let Some(kept) = attested_among_configured(attested, &configured_names) {
                    cfg.consumes = kept;
                }
            }
        }
        let ordered = repos::order(cfgs).map_err(|e| Error::InvalidArg(e.to_string()))?;
        verbose::log(
            1,
            format!(
                "chain: {}",
                ordered
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            ),
        );
        let mut by_name: std::collections::BTreeMap<String, chain::ChainRepo> = built
            .into_iter()
            .map(|(r, _)| (r.name.clone(), r))
            .collect();
        let repos: Vec<chain::ChainRepo> = ordered
            .iter()
            .filter_map(|c| by_name.remove(&c.name))
            .collect();
        warn_on_mixed_streams(&repos);
        return Ok(chain::RepoChain::new(repos));
    }

    Ok(chain::RepoChain::new(vec![
        local_chain_repo("local".to_string(), &ctx.repo_dir, provisional, facet)?.0,
    ]))
}

/// Say so when the chain spans two product lines.
///
/// `pkg repo add` refuses to create this, so reaching it means a hand-edited
/// `repos.d` or the deliberate `--allow-mixed-stream` migration window. It
/// warns rather than refuses on purpose: a machine part-way between streams
/// still needs pkg to work, and that is exactly when it is in this state.
fn warn_on_mixed_streams(repos: &[chain::ChainRepo]) {
    if let Some(streams) = chain::mixed_streams(repos) {
        crate::common::progress::eprint_line(format_args!(
            "warning: this repo chain spans {} product lines ({}). Packages \
             will resolve across builds that were never made or tested \
             together. Expected only while migrating between streams.",
            streams.len(),
            streams.join(", "),
        ));
    }
}

/// Returns the repo plus the consume edge it attests to (empty when it
/// publishes none).
fn local_chain_repo(
    name: String,
    dir: &std::path::Path,
    provisional: bool,
    facet: repo::Facet,
) -> Result<(chain::ChainRepo, Vec<String>), Error> {
    // Tiered pointer resolution builds the current set FROM the pins, so a
    // name published at several N-V-Rs resolves to the pinned one. Going
    // through load_current instead would drop such a name as ambiguous and
    // leave the pin unanswerable.
    let p = verbose::phase(format!("repo {name} (local {})", dir.display()));
    let current = repo::load_current_tiered(dir, provisional, facet)?;
    let index = current.index;
    let incomplete = current.ambiguous.into_keys().map(|id| (id.name, None)).collect();
    p.done_with(index_detail(&index));
    let meta = dir.join("metadata");
    let pins = match &current.pin_source {
        Some(path) => read_pins(path)?,
        None => chain::pins_from_index(&index),
    };
    // The floor binds with the pins it was published beside.
    let min_pkg = current
        .pin_source
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .map_or(Ok(None), |b| min_pkg::of_pin_bytes(&b));
    let min_pkg = refuse_bad_floor(&name, min_pkg)?;
    let chain::PinFile { consumes, stream, .. } = std::fs::read(meta.join("provisional_pins.json"))
        .map(|b| chain::PinFile::parse(&b))
        .unwrap_or_default();
    let sets = read_sets(&meta.join("sets.json"));
    Ok((
        chain::ChainRepo {
            name,
            index,
            pins,
            sets,
            stream,
            incomplete,
            min_pkg,
        },
        consumes,
    ))
}

/// A local repo's pins, from the tier [`repo::pin_tier`] chooses. `None`
/// only when neither pin file exists.
fn local_pins(dir: &std::path::Path, provisional: bool) -> Result<Option<chain::Pins>, Error> {
    repo::pin_tier(dir, provisional)?.map(|p| read_pins(&p)).transpose()
}

fn read_pins(path: &std::path::Path) -> Result<chain::Pins, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    chain::parse_pins(&bytes).ok_or_else(|| Error::Manifest {
        path: path.to_path_buf(),
        source: "not a pin file (no \"pins\" object)".into(),
    })
}

/// A repo's published `metadata/sets.json`, or empty when absent or
/// unparseable. Sets are ungated and optional, so a missing or malformed
/// file is "this repo contributes no sets," never a hard error at chain build.
fn read_sets(path: &std::path::Path) -> pkg_set::SetsJson {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| pkg_set::SetsJson::from_json(&s).ok())
        .unwrap_or_default()
}

/// An attested consume edge restricted to repos the client actually configures.
///
/// A repo attests its full build-time layering, which names internal repos the
/// client never installs from (Common attests it consumes `Buildroot-3.4`, a
/// build-only repo). Chain ordering only concerns configured repos, so a
/// dangling attested edge is dropped rather than being a fatal client
/// misconfiguration. Returns `None` when nothing attested is configured, so the
/// caller keeps the config's own consumes instead of blanking the edge.
fn attested_among_configured(
    attested: &[String],
    configured: &std::collections::BTreeSet<&str>,
) -> Option<Vec<String>> {
    let kept: Vec<String> = attested
        .iter()
        .filter(|c| configured.contains(c.as_str()))
        .cloned()
        .collect();
    (!kept.is_empty()).then_some(kept)
}

/// Where one repo's pins live, without loading its manifests.
enum RepoSrc {
    Local(std::path::PathBuf),
    Remote {
        url: String,
        root: std::path::PathBuf,
    },
}

/// `name -> owning repo`, derived from pin files alone (plus a cheap `pkgs/`
/// directory listing for a pointerless local repo). No manifest is parsed, so
/// this is the cheap attribution `pkg list` uses instead of a full chain
/// build. A name no configured repo answers for is simply absent (the caller
/// renders it as `-`).
pub fn repo_owners(ctx: &Ctx) -> Result<std::collections::BTreeMap<String, String>, Error> {
    let mut owners = std::collections::BTreeMap::new();
    for (name, src) in label_srcs(ctx)? {
        // Per repo, not per chain: an unreachable Common must not cost the
        // caller Base's names too.
        match owner_names(&src) {
            Ok(names) => {
                for pkg in names {
                    owners.entry(pkg).or_insert_with(|| name.clone());
                }
            }
            Err(e) => {
                crate::common::progress::eprint_line(format_args!("warning: {name}: no repo attribution ({e})"));
            }
        }
    }
    Ok(owners)
}

/// The metadata cache the labelling reads use.
///
/// These reads answer "which repo answers for this name" and "which sets exist"
/// -- they decorate a listing, they do not authorise an install. So they are
/// cache-first and survive an unreachable repo, where the install path
/// deliberately does not.
fn listing_cache() -> pkg_fetch_blob::MetadataCache {
    pkg_fetch_blob::MetadataCache::new(cache::metadata_dir())
}

/// One metadata target for a labelling read: the newest cached copy, and the
/// network only when nothing is cached at all.
///
/// A listing of /var/lib/pkg asks the repos nothing it needs. Even a
/// timestamp GET per repo made `pkg list` 3.4s online and a black-holed link
/// a connect timeout per repo. The bytes were verified when cached; a label
/// that lags a roll catches up the next time any command goes online.
fn label_target(
    url: &str,
    root: &std::path::Path,
    key: &str,
) -> Result<Option<(Vec<u8>, pins::PinSource)>, Error> {
    if let Some(bytes) = newest_cached(url, key) {
        return Ok(Some((bytes, pins::PinSource::Cache)));
    }
    // Absence is never cached, so a repo that publishes no sets would send
    // every listing to the network. Its pin file being cached says the repo
    // has been read; what is missing beside it, it does not publish.
    if key != repo_server_pins_key() && newest_cached(url, repo_server_pins_key()).is_some() {
        return Ok(None);
    }
    remote_metadata_cached(url, root, Some(&listing_cache()), key, true)
}

/// This user's cache or the system's, whichever saw the later timestamp.
/// Root's commands keep the system one current, and a user who only ever
/// runs `sudo pkg upgrade` would otherwise be labelled from their own first
/// listing forever.
fn newest_cached(url: &str, key: &str) -> Option<Vec<u8>> {
    let own = listing_cache().load(url, key);
    let system = match cache::system_metadata_dir() {
        d if d == cache::metadata_dir() => None,
        d => pkg_fetch_blob::MetadataCache::new(d).load(url, key),
    };
    pick_newest(own, system).map(|c| c.bytes)
}

/// Versions only count against the same timestamp signers; across a rotation
/// the system's copy, what the package manager last verified, wins.
fn pick_newest(
    own: Option<pkg_fetch_blob::CachedTarget>,
    system: Option<pkg_fetch_blob::CachedTarget>,
) -> Option<pkg_fetch_blob::CachedTarget> {
    match (own, system) {
        (Some(o), Some(s))
            if o.timestamp_signers == s.timestamp_signers
                && o.timestamp_version > s.timestamp_version =>
        {
            Some(o)
        }
        (o, s) => s.or(o),
    }
}

/// Each configured repo's published `sets.json`, highest precedence first, in
/// the same order [`build_chain`] would produce -- but reading metadata only,
/// never a manifest index. The cheap counterpart to `chain.merged_sets()` for
/// the one question the `pkg list` set overlay asks of the chain: which sets exist, and
/// which repos define them.
pub fn repo_sets(ctx: &Ctx) -> Result<Vec<(String, pkg_set::SetsJson)>, Error> {
    let mut out = Vec::new();
    for (name, src) in label_srcs(ctx)? {
        let sets = match &src {
            RepoSrc::Local(dir) => read_sets(&dir.join("metadata").join("sets.json")),
            RepoSrc::Remote { url, root } => {
                match label_target(url, root, repo_server_sets_key()) {
                    Ok(b) => b
                        .map(|(b, _)| b)
                        .and_then(|b| {
                            pkg_set::SetsJson::from_json(&String::from_utf8_lossy(&b)).ok()
                        })
                        .unwrap_or_default(),
                    Err(e) => {
                        crate::common::progress::eprint_line(format_args!("warning: {name}: no set metadata ({e})"));
                        pkg_set::SetsJson::default()
                    }
                }
            }
        };
        out.push((name, sets));
    }
    Ok(out)
}

/// The chain's repos as pin sources, highest precedence first -- the same
/// ordering [`build_chain`] produces (explicit flags in order; else repos.d
/// re-ordered by each repo's own attested consume edge, then priority; else
/// the single local `--repo`), but reading only the small consume edge, never
/// a manifest index.
///
/// The cache is for that consume-edge read: the edge lives in the pin file, so
/// ordering the chain otherwise costs a full TUF refresh per repo -- which
/// would sink the cheap path before it started.
fn ordered_repo_srcs_cached(
    ctx: &Ctx,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
) -> Result<Vec<(String, RepoSrc)>, Error> {
    ordered_repo_srcs_with(ctx, &|src| src_consumes(src, cache))
}

/// [`ordered_repo_srcs_cached`] for labelling reads: the consume edge comes
/// from [`label_target`], like everything else they read.
fn label_srcs(ctx: &Ctx) -> Result<Vec<(String, RepoSrc)>, Error> {
    ordered_repo_srcs_with(ctx, &|src| match src {
        RepoSrc::Local(_) => src_consumes(src, None),
        RepoSrc::Remote { url, root } => {
            match label_target(url, root, repo_server_pins_key()).ok().flatten() {
                Some((bytes, source)) => (chain::parse_consumes(&bytes), Some(source)),
                None => (Vec::new(), None),
            }
        }
    })
}

type ConsumesOf<'a> = dyn Fn(&RepoSrc) -> (Vec<String>, Option<pins::PinSource>) + Sync + 'a;

fn ordered_repo_srcs_with(
    ctx: &Ctx,
    consumes_of: &ConsumesOf<'_>,
) -> Result<Vec<(String, RepoSrc)>, Error> {
    if !ctx.repo_url.is_empty() {
        if ctx.repo_url.len() != ctx.tuf_root.len() {
            return Err(Error::InvalidArg(format!(
                "{} --repo-url but {} --tuf-root; each --repo-url needs a \
                 positionally-paired --tuf-root",
                ctx.repo_url.len(),
                ctx.tuf_root.len()
            )));
        }
        return Ok(ctx
            .repo_url
            .iter()
            .zip(&ctx.tuf_root)
            .map(|(url, root)| {
                (
                    url.clone(),
                    RepoSrc::Remote {
                        url: url.clone(),
                        root: root.clone(),
                    },
                )
            })
            .collect());
    }

    if !ctx.configured.is_empty() {
        let configured_names: std::collections::BTreeSet<&str> =
            ctx.configured.iter().map(|c| c.name.as_str()).collect();
        let mut cfgs = ctx.configured.clone();
        let srcs = cfgs.iter().map(src_of_cfg).collect::<Result<Vec<_>, _>>()?;
        // Each repo's edge is its own round trips, so they are asked at once.
        let edges: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = cfgs
                .iter()
                .zip(&srcs)
                .map(|(cfg, src)| {
                    scope.spawn(move || {
                        let p = verbose::phase(format!("consumes {}", cfg.name));
                        let (attested, source) = consumes_of(src);
                        match source {
                            Some(s) => p.done_with(format!("{} edge(s) [{s:?}]", attested.len())),
                            None => p.done_with(format!("{} edge(s)", attested.len())),
                        }
                        attested
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("consumes worker panicked"))
                .collect()
        });
        for (cfg, attested) in cfgs.iter_mut().zip(edges) {
            if let Some(kept) = attested_among_configured(&attested, &configured_names) {
                cfg.consumes = kept;
            }
        }
        let ordered = repos::order(cfgs).map_err(|e| Error::InvalidArg(e.to_string()))?;
        return ordered
            .iter()
            .map(|cfg| Ok((cfg.name.clone(), src_of_cfg(cfg)?)))
            .collect();
    }

    Ok(vec![(
        "local".to_string(),
        RepoSrc::Local(ctx.repo_dir.clone()),
    )])
}

fn src_of_cfg(cfg: &repos::RepoConfig) -> Result<RepoSrc, Error> {
    match (&cfg.url, &cfg.path) {
        (Some(url), _) => {
            let root = cfg.tuf_root.clone().ok_or_else(|| {
                Error::InvalidArg(format!("repo {} has url but no tuf_root", cfg.name))
            })?;
            Ok(RepoSrc::Remote {
                url: url.clone(),
                root,
            })
        }
        (None, Some(path)) => Ok(RepoSrc::Local(path.clone())),
        (None, None) => Err(Error::InvalidArg(format!(
            "repo {} has neither url nor path",
            cfg.name
        ))),
    }
}

/// The attested consume edge from a repo's pin file, and where that file came
/// from.
///
/// The source rides along because this is the first network work any command
/// does, and it runs before the pin chain is even built. `Network` here means
/// the repo rolled and the whole TUF chain was re-walked -- snapshot plus a
/// targets.json that is 4 MiB against Common -- which is the difference
/// between a command that costs one 475-byte GET and one that costs minutes.
/// Discarding it left `-vvv` reporting a long silence with no line to hang it
/// on.
fn src_consumes(
    src: &RepoSrc,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
) -> (Vec<String>, Option<pins::PinSource>) {
    match src {
        RepoSrc::Local(dir) => (
            std::fs::read(dir.join("metadata").join("provisional_pins.json"))
                .map(|b| chain::parse_consumes(&b))
                .unwrap_or_default(),
            None,
        ),
        RepoSrc::Remote { url, root } => {
            match remote_pins_cached(url, root, cache).ok().flatten() {
                Some((bytes, source)) => (chain::parse_consumes(&bytes), Some(source)),
                None => (Vec::new(), None),
            }
        }
    }
}

/// The names a repo answers for: its pinned names (blessed, else staged), or --
/// for a pointerless local repo -- the package directories under `pkgs/`.
fn owner_names(src: &RepoSrc) -> Result<Vec<String>, Error> {
    match src {
        RepoSrc::Local(dir) => {
            if let Some(pins) = local_pins(dir, false)? {
                return Ok(pins.into_keys().collect());
            }
            Ok(list_pkg_names(&dir.join("pkgs")))
        }
        RepoSrc::Remote { url, root } => {
            Ok(
                label_target(url, root, repo_server_pins_key())?
                    .map(|(b, _)| b)
                    .as_deref()
                    .and_then(chain::parse_pins)
                    .map(|p| p.into_keys().collect())
                    .unwrap_or_default(),
            )
        }
    }
}

/// Package-name directories directly under a canonical repo's `pkgs/`. A
/// missing or unreadable directory is no names, not an error.
fn list_pkg_names(pkgs: &std::path::Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(pkgs) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

fn tuf_lineage(url: &str, facet: repo::Facet) -> index_cache::Key {
    let mut lineage = index_cache::Key::new("tuf-targets", facet);
    lineage.push(url.as_bytes());
    lineage
}

/// What the configured repos publish, as far as this machine's caches already
/// know. `ids` holds `name/subpkg`; a repo whose index was never cached
/// contributes its pinned names only.
#[derive(Debug, Default)]
pub struct CachedCatalog {
    pub names: std::collections::BTreeSet<String>,
    pub ids: std::collections::BTreeSet<String>,
    pub sets: std::collections::BTreeSet<String>,
}

/// [`CachedCatalog`] for the chain. Never fetches and never builds an index,
/// so it is cheap enough for a tab press and can lag the repos by a roll.
pub fn cached_catalog(ctx: &Ctx) -> CachedCatalog {
    let mut out = CachedCatalog::default();
    let Ok(srcs) = ordered_repo_srcs_with(ctx, &|_| (Vec::new(), None)) else {
        return out;
    };
    for (_, src) in srcs {
        let sets = match &src {
            RepoSrc::Local(dir) => {
                match local_pins(dir, false) {
                    Ok(Some(pins)) => out.names.extend(pins.into_keys()),
                    _ => out.names.extend(list_pkg_names(&dir.join("pkgs"))),
                }
                read_sets(&dir.join("metadata").join("sets.json"))
            }
            RepoSrc::Remote { url, .. } => {
                let index = [repo::Facet::Resolve, repo::Facet::Full]
                    .into_iter()
                    .find_map(|f| index_cache::peek(&tuf_lineage(url, f)));
                match index {
                    Some(manifests) => {
                        for m in manifests {
                            out.ids.insert(format!("{}/{}", m.package.name, m.package.subpkg));
                            out.names.insert(m.package.name);
                        }
                    }
                    None => out.names.extend(
                        newest_cached(url, repo_server_pins_key())
                            .as_deref()
                            .and_then(chain::parse_pins)
                            .map(|p| p.into_keys().collect::<Vec<_>>())
                            .unwrap_or_default(),
                    ),
                }
                newest_cached(url, repo_server_sets_key())
                    .and_then(|b| pkg_set::SetsJson::from_json(&String::from_utf8_lossy(&b)).ok())
                    .unwrap_or_default()
            }
        };
        out.sets.extend(sets.sets.into_keys());
    }
    out
}

fn remote_chain_repo(
    name: String,
    url: &str,
    root_path: &std::path::Path,
    facet: repo::Facet,
) -> Result<(chain::ChainRepo, Vec<String>), Error> {
    // Pins and sets hang off the same verified targets.json as the index, so
    // they are fetched beside it rather than after it; the client's walk lock
    // keeps the three to one chain refresh.
    let (indexed, pins_bytes, sets_bytes) = std::thread::scope(|scope| {
        let pins = scope.spawn(|| remote_pins_bytes(url, root_path));
        let sets = scope.spawn(|| remote_sets_bytes(url, root_path));
        let indexed = remote_index_one(&name, url, root_path, facet);
        (
            indexed,
            pins.join().expect("pins worker panicked"),
            sets.join().expect("sets worker panicked"),
        )
    });
    let (index, incomplete) = indexed?;
    // The pin file is a hash-pinned target, so it and the consume edge it
    // carries arrive verified through the same signature chain as the
    // manifests. A repo that predates it falls back to the pointer-derived
    // current set and no edge.
    let file = pins_bytes?
        .map(|b| chain::PinFile::parse(&b))
        .unwrap_or_default();
    let pins = file.pins.unwrap_or_else(|| chain::pins_from_index(&index));
    let min_pkg = refuse_bad_floor(&name, file.min_pkg)?;
    let (consumes, stream) = (file.consumes, file.stream);
    let sets = sets_bytes?
        .and_then(|b| pkg_set::SetsJson::from_json(&String::from_utf8_lossy(&b)).ok())
        .unwrap_or_default();
    Ok((
        chain::ChainRepo {
            name,
            index,
            pins,
            sets,
            stream,
            incomplete,
            min_pkg,
        },
        consumes,
    ))
}

/// A `min_pkg` that is present but malformed fails the chain: ignoring it
/// would plan with the rules it exists to keep out.
fn refuse_bad_floor(
    repo: &str,
    floor: Result<Option<min_pkg::PkgVersion>, String>,
) -> Result<Option<min_pkg::PkgVersion>, Error> {
    floor.map_err(|e| {
        Error::Resolve(format!(
            "repo {repo}: {e}; refusing to plan from a repo whose floor on pkg cannot be read"
        ))
    })
}

/// Fetch a repo's `metadata/sets.json` as a hash-pinned TUF target, verified
/// through the same signature chain as pins and manifests. `None` when the
/// repo publishes no sets target (it predates sets, or defines none).
fn remote_sets_bytes(url: &str, root_path: &std::path::Path) -> Result<Option<Vec<u8>>, Error> {
    remote_sets_cached(url, root_path, Some(&listing_cache()), false)
}

/// [`remote_sets_bytes`] through the metadata cache. Without this the set
/// overlay built its own TUF client and refreshed the whole chain a second
/// time, doubling every `pkg list` -- 16 requests to 32 against a two-repo
/// chain, measured.
fn remote_sets_cached(
    url: &str,
    root_path: &std::path::Path,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
    tolerate_unreachable: bool,
) -> Result<Option<Vec<u8>>, Error> {
    Ok(remote_metadata_cached(
        url,
        root_path,
        cache,
        repo_server_sets_key(),
        tolerate_unreachable,
    )?
    .map(|(b, _)| b))
}

fn repo_server_sets_key() -> &'static str {
    "metadata/sets.json"
}

/// Through the metadata cache, so a chain build leaves fresh bytes behind
/// for [`label_target`] at the cost of nothing the build was not reading.
fn remote_pins_bytes(url: &str, root_path: &std::path::Path) -> Result<Option<Vec<u8>>, Error> {
    Ok(remote_pins_cached(url, root_path, Some(&listing_cache()))?.map(|(b, _)| b))
}

/// The current set for one repo, memoized per process: `FullManifests` asks
/// for a target per selected package, and current.json is megabytes. Same
/// keying and lifetime as [`tuf_client`].
pub(crate) fn tuf_current(
    url: &str,
    root_path: &std::path::Path,
) -> Result<Option<std::sync::Arc<pkg_fetch_blob::TargetMapView>>, Error> {
    let key = (url.to_string(), root_path.to_path_buf());
    let mut map = CURRENTS
        .get_or_init(Default::default)
        .lock()
        .map_err(|e| Error::Resolve(format!("tuf current registry poisoned: {e}")))?;
    if let Some(c) = map.get(&key) {
        return Ok(c.clone());
    }
    let client = tuf_client(url, root_path)?;
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    let current = current_map(&client, &view)?.map(std::sync::Arc::new);
    map.insert(key, current.clone());
    Ok(current)
}

/// The repo's `archive.json` view, once per (url, root) per process: a large
/// target the explicit-version paths ask for once per selected manifest.
fn tuf_archive(
    url: &str,
    root_path: &std::path::Path,
) -> Result<std::sync::Arc<pkg_fetch_blob::ArchiveView>, Error> {
    let key = (url.to_string(), root_path.to_path_buf());
    let mut map = ARCHIVES
        .get_or_init(Default::default)
        .lock()
        .map_err(|e| Error::Resolve(format!("tuf archive registry poisoned: {e}")))?;
    if let Some(a) = map.get(&key) {
        return Ok(a.clone());
    }
    let client = tuf_client(url, root_path)?;
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    let archive = std::sync::Arc::new(
        client
            .fetch_archive(&view)
            .map_err(|e| Error::Resolve(format!("fetch archive.json: {e}")))?,
    );
    map.insert(key, archive.clone());
    Ok(archive)
}

/// Drop the per-process client registry, so the next read walks the chain
/// again and sees whatever the repo has published since.
///
/// A client is deliberately one snapshot (`tuf_client`), which is right for
/// a command and wrong for a process that outlives one. Nothing in the CLI
/// needs this -- one invocation is one command -- but a test that plays
/// several commands against one server does.
pub fn forget_tuf_clients() {
    if let Some(m) = CLIENTS.get() {
        if let Ok(mut map) = m.lock() {
            map.clear();
        }
    }
    // The derived views are memoized against the same snapshot, so leaving
    // them would hand the next command a current set the chain no longer
    // names.
    if let Some(m) = CURRENTS.get() {
        if let Ok(mut map) = m.lock() {
            map.clear();
        }
    }
    if let Some(m) = ARCHIVES.get() {
        if let Ok(mut map) = m.lock() {
            map.clear();
        }
    }
}

type Clients = std::collections::BTreeMap<
    (String, std::path::PathBuf),
    (std::sync::Arc<pkg_fetch_blob::TufClient>, trust_state::Anchor),
>;
static CLIENTS: std::sync::OnceLock<std::sync::Mutex<Clients>> = std::sync::OnceLock::new();

type Currents = std::collections::BTreeMap<
    (String, std::path::PathBuf),
    Option<std::sync::Arc<pkg_fetch_blob::TargetMapView>>,
>;
static CURRENTS: std::sync::OnceLock<std::sync::Mutex<Currents>> = std::sync::OnceLock::new();

type Archives = std::collections::BTreeMap<
    (String, std::path::PathBuf),
    std::sync::Arc<pkg_fetch_blob::ArchiveView>,
>;
static ARCHIVES: std::sync::OnceLock<std::sync::Mutex<Archives>> = std::sync::OnceLock::new();

/// One TUF client per (repo URL, trust root) for the life of the process.
///
/// A client pins the snapshot it first verified, so sharing one across a
/// command's reads keeps them coherent: the repo column, the consume edge and
/// the set overlay all describe the same instant. Keyed on the root path as
/// well as the URL, since one URL under two roots must not share a snapshot.
fn tuf_client(
    url: &str,
    root_path: &std::path::Path,
) -> Result<std::sync::Arc<pkg_fetch_blob::TufClient>, Error> {
    let key = (url.to_string(), root_path.to_path_buf());
    let mut map = CLIENTS
        .get_or_init(Default::default)
        .lock()
        .map_err(|e| Error::Resolve(format!("tuf client registry poisoned: {e}")))?;
    if let Some((c, _)) = map.get(&key) {
        return Ok(c.clone());
    }
    let root_bytes = std::fs::read(root_path).map_err(|source| Error::Io {
        path: root_path.to_path_buf(),
        source,
    })?;
    let mut client = pkg_fetch_blob::TufClient::with_root_bytes(url.to_string(), &root_bytes)
        .map_err(|e| Error::InvalidArg(e.to_string()))?
        // targets.json is the last per-command cost that grows with the
        // repo: 4.0 MiB against Common, and every command re-downloaded
        // it. It only changes when the repo rolls, and the timestamp says
        // whether it has.
        .with_metadata_cache(pkg_fetch_blob::MetadataCache::new(cache::metadata_dir()))
        // A command is one-shot: with no route, every request otherwise paid
        // the full retry backoff before failing the same way.
        .with_fail_fast();
    // What this machine has already trusted for this repo, so a replayed older
    // set is refused rather than installed. Absent means first contact, which
    // is not something to refuse.
    let anchor = trust_state::Anchor::new(root_path, &root_bytes);
    if let Some(floor) = trust_state::load(url, &anchor) {
        client = client.with_trusted_versions(floor);
    }
    if let Some((version, digest)) = trust_state::root_digest(url, &anchor) {
        client = client.with_trusted_root_digest(version, digest);
    }
    let client = std::sync::Arc::new(client);
    map.insert(key, (client.clone(), anchor));
    Ok(client)
}

/// Persist what every client this command built ended up trusting.
///
/// Once at the end of the command rather than after each refresh: a command
/// reads a repo several times through one client, the versions cannot move
/// while it does, and the floor is only useful to the NEXT command. Doing it
/// here also means one place has to be right about not recording a client
/// that verified nothing.
pub fn record_trusted_versions() {
    let Some(registry) = CLIENTS.get() else {
        return;
    };
    let Ok(map) = registry.lock() else {
        return;
    };
    for ((url, _), (client, anchor)) in map.iter() {
        let seen = client.observed_versions();
        // All zeroes is "this client never verified anything" -- it was built
        // and then the command failed, or took a path that asks nothing.
        // Writing it would erase the floor instead of raising it.
        if seen == pkg_fetch_blob::TrustedVersions::default() {
            continue;
        }
        let digest = client.trusted_root_digest().ok();
        trust_state::record(url, anchor, seen, client.effective_floor(), digest);
        trust_state::record_roots(url, anchor, client.walked_roots());
    }
}

/// Is this a repo we could not reach, rather than one that answered wrongly?
///
/// The distinction governs whether stale cached metadata may stand in. A
/// connection refused, a DNS failure, a timeout, a 5xx -- the repo said
/// nothing, so the last thing it said is still the best available answer. A
/// signature failure, a hash mismatch or a timestamp rollback is the repo
/// answering, badly, and must never be papered over with older bytes: that is
/// precisely the attack the cache exists to detect.
fn unreachable(e: &pkg_fetch_blob::Error) -> bool {
    matches!(
        e,
        pkg_fetch_blob::Error::Http { .. } | pkg_fetch_blob::Error::Io { .. }
    )
}

/// Previously-verified bytes for a target whose repo is unreachable.
///
/// Warns either way, and that is the point. Handing back stale metadata
/// silently is worse than the failure it replaces; and a miss must not be
/// allowed to read as `Ok(None)`, which up the stack means "this repo
/// publishes no such target" -- an unreachable repo would then be
/// indistinguishable from an empty one.
fn stale_fallback(
    cache: &pkg_fetch_blob::MetadataCache,
    url: &str,
    key: &str,
    why: &pkg_fetch_blob::Error,
) -> Option<(Vec<u8>, pins::PinSource)> {
    let got = cache.load(url, key);
    // Once per repo, not once per target: a listing reads pins and sets from
    // each, and four near-identical paragraphs of transport error bury the one
    // fact the operator needs -- this repo is down, you are reading cache.
    crate::common::progress::clear();
    if warn_once(url) {
        match &got {
            Some(_) => {
                eprintln!("warning: {url} unreachable ({why}); listing from cached metadata")
            }
            None => eprintln!("warning: {url} unreachable ({why}); nothing cached for it"),
        }
    }
    got.map(|entry| (entry.bytes, pins::PinSource::Stale))
}

/// True the first time this process is asked about `url`.
fn warn_once(url: &str) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeSet<String>>> =
        std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
        .lock()
        .map(|mut s| s.insert(url.to_string()))
        .unwrap_or(true)
}

/// The pin file plus where it came from. With a [`pkg_fetch_blob::MetadataCache`] the common
/// case -- repo has not rolled -- costs one 475-byte GET of `timestamp.json`
/// instead of the whole chain. Without one, the previous full-refresh
/// behaviour, unchanged.
fn remote_pins_cached(
    url: &str,
    root_path: &std::path::Path,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
) -> Result<Option<(Vec<u8>, pins::PinSource)>, Error> {
    remote_metadata_cached(url, root_path, cache, repo_server_pins_key(), false)
}

/// One hash-pinned metadata target, verified through the repo's signature
/// chain, or `None` when unpublished. `tolerate_unreachable` lets cached bytes
/// stand in for an unreachable repo, for reads that only label output.
fn remote_metadata_cached(
    url: &str,
    root_path: &std::path::Path,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
    key: &str,
    tolerate_unreachable: bool,
) -> Result<Option<(Vec<u8>, pins::PinSource)>, Error> {
    let client = tuf_client(url, root_path)?;
    if let Some(cache) = cache {
        // A rollback refusal is a real trust failure and must surface; a
        // missing pin target is just an older repo.
        let got = match client.fetch_target_cached(cache, key) {
            Ok(got) => got,
            Err(e) if tolerate_unreachable && unreachable(&e) => {
                return Ok(stale_fallback(cache, url, key, &e));
            }
            Err(e) => return Err(Error::Resolve(format!("tuf: {e}"))),
        };
        return Ok(got.map(|f| {
            let src = match f.source {
                pkg_fetch_blob::TargetSource::Cache => pins::PinSource::Cache,
                pkg_fetch_blob::TargetSource::Network => pins::PinSource::Network,
            };
            (f.bytes, src)
        }));
    }
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    Ok(client
        .fetch_optional_target(&view, key)
        .map_err(|e| Error::Resolve(format!("tuf: {key}: {e}")))?
        .map(|bytes| (bytes, pins::PinSource::Network)))
}

/// The chain's pin maps alone, in the same precedence order [`build_chain`]
/// produces, without parsing a single manifest. This is what answers "what
/// N-V-R does the chain name?" cheaply; see [`pins`] for what that can and
/// cannot conclude.
pub fn pin_chain(
    ctx: &Ctx,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
    provisional: bool,
) -> Result<pins::PinChain, Error> {
    let mut repos = Vec::new();
    for (name, src) in ordered_repo_srcs_cached(ctx, cache)? {
        let p = verbose::phase(format!("pins {name}"));
        let (map, schemas, backed, source, floor) = src_pins(&src, cache, provisional)?;
        p.done_with(format!("{} pin(s) [{source:?}]", map.len()));
        let min_pkg = refuse_bad_floor(&name, floor)?;
        repos.push(pins::PinnedRepo {
            name,
            pins: map,
            pin_backed: backed,
            source,
            schemas,
            min_pkg,
        });
    }
    verbose::log(
        1,
        format!(
            "pin chain: {}",
            repos
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
                .join(" -> ")
        ),
    );
    Ok(pins::PinChain::from_repos(repos))
}

/// [`pin_chain`] for a read that only labels: every remote pin file through
/// [`label_target`]. A repo with nothing cached and no route is unbacked.
pub fn label_pin_chain(ctx: &Ctx) -> Result<pins::PinChain, Error> {
    let mut repos = Vec::new();
    for (name, src) in label_srcs(ctx)? {
        let (pins, schemas, pin_backed, source, floor) = match &src {
            RepoSrc::Local(_) => src_pins(&src, None, false)?,
            RepoSrc::Remote { url, root } => {
                parsed_pins(label_target(url, root, repo_server_pins_key())?)
            }
        };
        // Labels decide nothing, so a floor that does not parse is no floor here.
        let min_pkg = floor.unwrap_or_default();
        repos.push(pins::PinnedRepo { name, pins, pin_backed, source, schemas, min_pkg });
    }
    Ok(pins::PinChain::from_repos(repos))
}

/// A repo's pins as the cheap tier reads them: the map, the schemas its
/// pins record, whether it published a pin file, where it came from, and its
/// `min_pkg`.
type SrcPins = (
    chain::Pins,
    std::collections::BTreeMap<String, u32>,
    bool,
    pins::PinSource,
    Result<Option<min_pkg::PkgVersion>, String>,
);

fn parsed_pins(got: Option<(Vec<u8>, pins::PinSource)>) -> SrcPins {
    match got {
        Some((bytes, source)) => match chain::parse_pins(&bytes) {
            Some(p) => (p, chain::parse_pin_schemas(&bytes), true, source, min_pkg::of_pin_bytes(&bytes)),
            None => (chain::Pins::new(), Default::default(), false, source, Ok(None)),
        },
        None => (chain::Pins::new(), Default::default(), false, pins::PinSource::Network, Ok(None)),
    }
}

/// One repo's pin map, whether it published one at all, and where it came from.
fn src_pins(
    src: &RepoSrc,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
    provisional: bool,
) -> Result<SrcPins, Error> {
    match src {
        RepoSrc::Local(dir) => {
            // A remote repo serves only the staged file, so it needs no such
            // choice.
            let bytes = repo::pin_tier(dir, provisional)?.and_then(|p| std::fs::read(p).ok());
            let schemas = bytes.as_deref().map(chain::parse_pin_schemas).unwrap_or_default();
            let floor = bytes.as_deref().map_or(Ok(None), min_pkg::of_pin_bytes);
            match local_pins(dir, provisional)? {
                Some(p) => Ok((p, schemas, true, pins::PinSource::Local, floor)),
                None => Ok((chain::Pins::new(), schemas, false, pins::PinSource::Local, Ok(None))),
            }
        }
        RepoSrc::Remote { url, root } => Ok(parsed_pins(remote_pins_cached(url, root, cache)?)),
    }
}

fn repo_server_pins_key() -> &'static str {
    "metadata/provisional_pins.json"
}

/// See [`repo_index_for_history`].
fn history_index(
    ctx: &Ctx,
    facet: repo::Facet,
    names: &std::collections::BTreeSet<String>,
) -> Result<CurrentRepo, Error> {
    if is_bare_local(ctx) {
        let p = verbose::phase(format!(
            "repo local {} (current, plus history of {} name(s))",
            ctx.repo_dir.display(),
            names.len()
        ));
        let current = repo::load_current(&ctx.repo_dir, facet)?;
        let mut index = current.index;
        if !names.is_empty() {
            let full = repo::load(&ctx.repo_dir, facet)?;
            for m in full.manifests().filter(|m| names.contains(&m.package.name)) {
                if index.exact(&pkg_resolve::Selected::from_manifest(m)).is_none() {
                    index.insert(m.clone());
                }
            }
        }
        p.done_with(index_detail(&index));
        return Ok(CurrentRepo { index, ambiguous: current.ambiguous, needs_newer: Default::default() });
    }
    let chain = build_chain(ctx, false, facet)?;
    let needs_newer = NeedsNewer::of_chain(ctx, &chain);
    let mut idx = chain.into_shadowed_index();
    for m in builds_of(ctx, facet, names)? {
        if idx.exact(&pkg_resolve::Selected::from_manifest(&m)).is_none() {
            idx.insert(m);
        }
    }
    Ok(CurrentRepo { index: idx, ambiguous: std::collections::BTreeMap::new(), needs_newer })
}

/// Every build of `names` any repo in the chain has published, current or
/// superseded, in chain order: `archive.json` for a remote repo, the whole
/// tree for a local one. Only for the names given -- see
/// [`repo_index_for_history`] for what folding in everything cost.
pub fn history_builds(
    ctx: &Ctx,
    facet: repo::Facet,
    names: &std::collections::BTreeSet<String>,
) -> Result<pkg_resolve::RepoIndex, Error> {
    interp_answerable(
        facet,
        |f| Ok(pkg_resolve::RepoIndex::from_manifests(builds_of(ctx, f, names)?)),
        |idx| vec![idx],
    )
}

fn builds_of(
    ctx: &Ctx,
    facet: repo::Facet,
    names: &std::collections::BTreeSet<String>,
) -> Result<Vec<pkg_format::Manifest>, Error> {
    let mut out = Vec::new();
    if names.is_empty() {
        return Ok(out);
    }
    for (label, src) in ordered_repo_srcs_cached(ctx, Some(&listing_cache()))? {
        match &src {
            RepoSrc::Remote { url, root } => {
                out.extend(archived_of(&label, url, root, names, facet)?)
            }
            RepoSrc::Local(dir) => out.extend(
                repo::load(dir, facet)?
                    .manifests()
                    .filter(|m| names.contains(&m.package.name))
                    .cloned(),
            ),
        }
    }
    Ok(out)
}

/// Every build of `names` that one remote repo's `archive.json` lists, read
/// through the target cache. A 404 skips that build, as the archive is
/// append-only and outlives bytes the repo has dropped; a body that fails its
/// pin fails the command.
fn archived_of(
    label: &str,
    url: &str,
    root: &std::path::Path,
    names: &std::collections::BTreeSet<String>,
    facet: repo::Facet,
) -> Result<Vec<pkg_format::Manifest>, Error> {
    let client = tuf_client(url, root)?;
    let archive = tuf_archive(url, root)?;
    let mut evicted: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let keys: Vec<&String> = archive
        .pkg_meta_keys()
        .filter(|k| {
            let Some(t) = repo_layout::parse_pkgs_target_key(k).filter(|t| names.contains(&t.name)) else {
                return false;
            };
            // Its payload is gone on purpose: a build no transaction can install.
            let gone = archive
                .target(k)
                .and_then(|tf| tf.custom.as_ref())
                .is_some_and(|c| c.get(repo_layout::TARGET_CUSTOM_EVICTED).is_some());
            if gone {
                *evicted.entry(t.name).or_default() += 1;
            }
            !gone
        })
        .collect();
    for (name, n) in evicted.iter().filter(|_| !HUSH_HISTORY_NOTES.load(std::sync::atomic::Ordering::Relaxed)) {
        crate::common::progress::eprint_line(format_args!(
            "note: {n} older {name} package(s) in {label} are evicted: the repo keeps their \
             metadata but no longer serves their payload, so they cannot be installed"
        ));
    }
    let enumeration = Enumeration::History(&archive);
    let (sources, fetched) =
        ensure_cached(&client, &enumeration, &keys, &cache::targets_dir(), label)?;
    verbose::log(
        2,
        format!(
            "archive {label}: {} build(s) of {} name(s), {fetched} fetched",
            keys.len(),
            names.len()
        ),
    );
    let mut out = Vec::with_capacity(keys.len());
    for (k, r) in keys.iter().zip(parse_targets(&sources, facet)) {
        match r {
            Ok((m, _)) => out.push(m),
            Err((e, _)) => {
                crate::common::progress::eprint_line(format_args!("warning: skipping unreadable manifest {k}: {e}"));
            }
        }
    }
    Ok(out)
}

/// The bounded current set as one hash-pinned target, or None when the repo's
/// producer predates the split. Through the content-addressed target cache, not
/// `TufClient::fetch_current`, which streams 4.2 MiB from the network per call.
fn current_map(
    client: &pkg_fetch_blob::TufClient,
    view: &pkg_fetch_blob::TufView,
) -> Result<Option<pkg_fetch_blob::TargetMapView>, Error> {
    let Some(target) = view.target(pkg_fetch_blob::CURRENT_TARGET_KEY) else {
        return Ok(None);
    };
    let bytes = target_bytes_cached(client, pkg_fetch_blob::CURRENT_TARGET_KEY, target)?;
    pkg_fetch_blob::parse_target_map(&bytes, pkg_fetch_blob::CURRENT_TARGET_KEY)
        .map(Some)
        .map_err(|e| Error::Resolve(format!("current.json: {e}")))
}

/// Build the [`RepoIndex`](pkg_resolve::RepoIndex) for a single remote TUF repo -- verbatim the logic
/// the single-`--repo-url` path has always run.
fn remote_index_one(
    label: &str,
    url: &str,
    root_path: &std::path::Path,
    facet: repo::Facet,
) -> Result<(pkg_resolve::RepoIndex, chain::Incomplete), Error> {
    // Through the shared registry, not a fresh client: that is where the one
    // snapshot per command lives, and where the metadata cache is attached.
    // Building one here meant this path walked the whole chain every command
    // while every other reader was reusing it.
    let client = tuf_client(url, root_path)?;
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    let current = current_map(&client, &view)?;
    index_cached(
        &client,
        Enumeration::Current(&view, current.as_ref()),
        label,
        url,
        facet,
    )
}

/// Where one manifest's verified bytes are, once [`ensure_cached`] has run.
enum TargetBytes {
    /// In the content-addressed cache, at this path, pinned at this sha256.
    Cached(std::path::PathBuf, String),
    /// Fetched and verified this run, but the cache could not take it (no
    /// writable cache dir, or the target carries no sha256 to address it by).
    /// Held in memory rather than re-fetched.
    Held(Vec<u8>),
    /// Named by the signed enumeration but 404 at this URL. archive.json
    /// is append-only, so a build the repo has since lost the bytes of stays
    /// listed forever; it is skipped like a manifest that does not parse.
    Missing(String),
}

/// A signed enumeration of `pkg-meta` targets to build an index from.
///
/// `targets.json` names the current set; `archive.json` names everything the
/// repo has ever published, which is what an explicit `name=N-V-R` reads the
/// named builds out of. The two views have the same shape and differ only in
/// how a target's bytes are fetched, so the target cache and the parallel
/// parse are one path rather than two that drift. Only the current set is
/// ever indexed whole.
enum Enumeration<'a> {
    /// The bounded current set. The `current.json` map when the repo pins one,
    /// else `None` and the `pkgs/` entries in `targets.json` answer instead --
    /// see [`pkg_fetch_blob::CURRENT_TARGET_KEY`]. The view is carried either
    /// way, because it is what the fallback reads and what pins the map.
    Current(
        &'a pkg_fetch_blob::TufView,
        Option<&'a pkg_fetch_blob::TargetMapView>,
    ),
    History(&'a pkg_fetch_blob::ArchiveView),
}

impl Enumeration<'_> {
    fn pkg_meta_keys(&self) -> Vec<&String> {
        match self {
            // current.json is authoritative for what is current once the repo
            // publishes it, so it decides the set rather than merging with
            // targets.json -- which after the transition carries none of these
            // keys at all.
            Self::Current(_, Some(c)) => c.pkg_meta_keys().collect(),
            Self::Current(v, None) => v.pkg_meta_keys().collect(),
            Self::History(a) => a.pkg_meta_keys().collect(),
        }
    }

    fn target(&self, key: &str) -> Option<&pkg_tuf::TargetFile> {
        match self {
            Self::Current(v, c) => c.and_then(|c| c.target(key)).or_else(|| v.target(key)),
            Self::History(a) => a.target(key),
        }
    }

    fn fetch(
        &self,
        client: &pkg_fetch_blob::TufClient,
        key: &str,
    ) -> Result<Vec<u8>, pkg_fetch_blob::Error> {
        match self {
            // Verified against the map's own entry, the way an archived body
            // is. Identical bytes to the targets.json copy through the
            // transition, and the only copy after it.
            Self::Current(_, Some(c)) => {
                client.fetch_mapped_bytes(c, pkg_fetch_blob::CURRENT_TARGET_KEY, key)
            }
            Self::Current(v, None) => client.fetch_target_bytes(v, key),
            Self::History(a) => client.fetch_archived_bytes(a, key),
        }
    }
}

/// The most manifests a resolve request fetches one by one when the repo's
/// resolve-index cannot answer. A few is a warm cache catching up; past this
/// it is the per-manifest walk the index exists to replace -- about 1.8 GETs
/// a second against the public repo, hours for Common -- and a broken index
/// is refused instead.
const MAX_MANIFEST_WALK: usize = 64;

/// Build a remote repo's current-set index, reading each `pkg-meta` from the
/// content-addressed target cache (re-hashed against the verified view) and
/// fetching only what is missing.
fn index_cached(
    client: &pkg_fetch_blob::TufClient,
    enumeration: Enumeration<'_>,
    label: &str,
    url: &str,
    facet: repo::Facet,
) -> Result<(pkg_resolve::RepoIndex, chain::Incomplete), Error> {
    let keys: Vec<&String> = enumeration.pkg_meta_keys();

    // A pkg-meta's reuse token is the sha256 the signed enumeration pins it
    // at: the target's content identity, straight out of verified metadata.
    let token = |k: &str| {
        enumeration
            .target(k)
            .and_then(|t| t.hashes.get("sha256"))
            .cloned()
            .unwrap_or_default()
    };
    let cacheable = keys.len() >= index_cache::MIN_MANIFESTS;
    // One lineage whichever file answered: the set is the same set, and the
    // exact key already covers every (key, sha256) pair in it, so a repo that
    // starts publishing current.json reuses its index rather than rebuilding it.
    let lineage = tuf_lineage(url, facet);
    let mut exact = index_cache::Key::new("tuf-targets-exact", facet);
    exact.push(url.as_bytes());
    let tokens: Vec<String> = keys.iter().map(|k| token(k)).collect();
    for (k, t) in keys.iter().zip(&tokens) {
        exact.push(k.as_bytes());
        exact.push(t.as_bytes());
    }
    let lookup = index_cache::Lookup {
        lineage,
        exact: exact.hex(),
    };

    let mut reusable = None;
    if cacheable {
        match index_cache::load(&lookup, label) {
            Some(index_cache::Hit::Whole(manifests, skipped)) => {
                let mut idx = pkg_resolve::RepoIndex::new();
                for m in manifests {
                    idx.insert(m);
                }
                return Ok((idx, names_of_keys(&skipped)));
            }
            Some(index_cache::Hit::Reusable(map)) => reusable = Some(map),
            None => {}
        }
    }

    // One target instead of one per manifest, when the repo publishes it.
    // The index carries no file lists beyond what resolution reads, so it
    // cannot answer a Full request -- see pkg_format::index::retains_file.
    let mut index_unusable = None;
    if let (Enumeration::Current(view, _), repo::Facet::Resolve) = (&enumeration, facet) {
        match published_resolve_index(client, view, label, &lookup, &keys, &tokens)? {
            Ok((idx, stubs)) => return Ok((idx, names_of_keys(&stubs))),
            Err(why) => index_unusable = Some(why),
        }
    }

    // What the cache cannot answer for. On a repo that published one package
    // this is one key, so the fetch, the hash check and the parse below all
    // shrink to it -- the cached target bytes for the other 19,000 are not
    // even read.
    let wanted: Vec<&String> = match &reusable {
        Some(map) => keys
            .iter()
            .zip(&tokens)
            .filter(|(_, t)| !map.contains_key(*t))
            .map(|(k, _)| *k)
            .collect(),
        None => keys.clone(),
    };
    if reusable.is_some() {
        verbose::log(
            2,
            format!(
                "index cache {label}: reusing {} manifest(s), fetching and parsing {}",
                keys.len() - wanted.len(),
                wanted.len()
            ),
        );
    }

    let dir = cache::targets_dir();
    if let Some(why) = index_unusable {
        let uncached = wanted
            .iter()
            .filter(|k| cached_target(&enumeration, k, &dir).is_none())
            .count();
        if uncached > MAX_MANIFEST_WALK {
            return Err(Error::Resolve(format!(
                "repo {label} {why}; answering without it means fetching {uncached} \
                 manifest(s) one by one, which is refused. Republish the repo -- \
                 every roll rewrites the index -- or disable it in repos.d."
            )));
        }
        verbose::log(
            1,
            format!("resolve-index {label}: {why}; reading {uncached} manifest(s) instead"),
        );
    }
    let mut tally = verbose::Tally::default();

    let t = std::time::Instant::now();
    let (sources, fetched) = ensure_cached(client, &enumeration, &wanted, &dir, label)?;
    tally.fetch = t.elapsed();
    verbose::log(
        2,
        format!(
            "targets {label}: {} of {} manifest(s) from cache, {fetched} fetched",
            wanted.len() - fetched,
            wanted.len()
        ),
    );

    // After the hits are recorded, so this run's entries are not candidates.
    if let Some((n, bytes)) = cache::prune_targets_if_due(&dir) {
        verbose::log(
            1,
            format!(
                "target cache: pruned {n} expired entry(s), {}",
                units::bytes(bytes)
            ),
        );
    }

    let t = std::time::Instant::now();
    let parsed = parse_targets(&sources, facet);
    tally.parse = t.elapsed();

    let mut fresh: std::collections::HashMap<&String, pkg_format::Manifest> =
        std::collections::HashMap::with_capacity(wanted.len());
    let mut newer: std::collections::HashMap<&String, u32> = std::collections::HashMap::new();
    for (k, r) in wanted.iter().zip(parsed) {
        match r {
            Ok((manifest, len)) => {
                tally.bytes += len;
                tally.count += 1;
                fresh.insert(*k, manifest);
            }
            // Not broken, just newer: the chain reports these once, with what
            // to do about them.
            Err((_, Some(schema))) => {
                newer.insert(*k, schema);
            }
            // Same tolerance the local walk has: one malformed manifest must
            // not brick every command that reads this repo.
            Err((e, None)) => {
                crate::common::progress::eprint_line(format_args!("warning: skipping unreadable manifest {k}: {e}"));
            }
        }
    }

    // Order matters: RepoIndex::candidates reports insertion order, and
    // pkg_meta_keys is a sorted, deterministic walk -- so rebuilding in
    // `keys` order gives the same candidate lists whether a manifest was
    // reused or freshly parsed, and storing in that order means the next
    // decode replays it.
    let mut reusable = reusable.unwrap_or_default();
    let mut ordered: Vec<(String, pkg_format::Manifest)> = Vec::with_capacity(keys.len());
    let mut skipped: Vec<index_codec::Skipped> = Vec::new();
    for (k, t) in keys.iter().zip(&tokens) {
        match fresh.remove(*k).or_else(|| reusable.remove(t)) {
            Some(m) => ordered.push((t.clone(), m)),
            None => skipped.push(index_codec::Skipped { key: (*k).clone(), schema: newer.get(*k).copied() }),
        }
    }
    // An incomplete set is cached, but only with the keys it could not read
    // recorded alongside, so a hit reports them again rather than inheriting
    // the gap in silence. Refusing to cache instead meant a repo with one
    // permanently unreadable manifest never got a warm index at all -- which
    // is every history build against Common, where four superseded ca-trust
    // manifests carry a homepage typo and archive.json is append-only, so
    // they will never parse and never go away.
    if cacheable {
        let ts: Vec<String> = ordered.iter().map(|(t, _)| t.clone()).collect();
        let ms: Vec<&pkg_format::Manifest> = ordered.iter().map(|(_, m)| m).collect();
        index_cache::store(&lookup, &ts, &skipped, &ms, label);
    }
    let mut idx = pkg_resolve::RepoIndex::new();
    for (_, m) in ordered {
        idx.insert(m);
    }
    verbose::log_tally(&tally, &format!("repo {url}"));
    Ok((idx, names_of_keys(&skipped)))
}

/// Package names of skipped `pkgs/...` target keys, each with the newest
/// schema any of its keys needs. A key that does not parse as one names no
/// package this could hold back.
fn names_of_keys(keys: &[index_codec::Skipped]) -> chain::Incomplete {
    let mut out = chain::Incomplete::new();
    for k in keys {
        let Some(t) = repo_layout::parse_pkgs_target_key(&k.key) else { continue };
        let slot = out.entry(t.name.to_string()).or_insert(None);
        *slot = (*slot).max(k.schema);
    }
    out
}

/// Build the whole index from the repo's published resolution index, a
/// hash-pinned target: one GET instead of one per manifest. The v2 container
/// is preferred, since it carries what this pkg cannot read as stubs rather
/// than not at all; v1 answers for a repo that predates v2. The entries must
/// be exactly the pointer's keys; the inner `Err` says why it cannot answer.
/// On success, also the stubs as skipped keys.
fn published_resolve_index(
    client: &pkg_fetch_blob::TufClient,
    view: &pkg_fetch_blob::TufView,
    label: &str,
    lookup: &index_cache::Lookup,
    keys: &[&String],
    tokens: &[String],
) -> Result<Result<(pkg_resolve::RepoIndex, Vec<index_codec::Skipped>), String>, Error> {
    // v2 first; v1 when v2 cannot be used. A repo still publishing v1 holds
    // nothing above schema 1, so falling back loses no stub.
    let t = std::time::Instant::now();
    let mut why = "publishes no resolve-index".to_string();
    let mut found = None;
    for key in [RESOLVE_INDEX_V2_KEY, RESOLVE_INDEX_KEY] {
        let Some(target) = view.target(key) else { continue };
        let bytes = match target_bytes_cached(client, key, target) {
            Ok(b) => b,
            // A repo that advertises an index but cannot serve it is a repo
            // problem, not a reason to fail a command the manifests can answer.
            Err(e) => {
                why = format!("advertises a resolve-index it cannot serve ({e})");
                continue;
            }
        };
        let decoded = match key {
            RESOLVE_INDEX_V2_KEY => pkg_format::index::decode_v2(&bytes).map(|d| (d.manifests, d.stubs)),
            _ => pkg_format::index::decode(&bytes).map(|m| (m, Vec::new())),
        };
        match decoded {
            Some(d) => {
                found = Some((bytes, d));
                break;
            }
            None => why = "publishes a resolve-index this build cannot read (a newer format?)".into(),
        }
    }
    let Some((bytes, (manifests, stubs))) = found else {
        return Ok(Err(why));
    };
    // The pointer says which manifests are current. An index that does not
    // cover exactly those describes a different set than targets.json does,
    // and the manifests are the source of truth.
    let by_key: std::collections::HashMap<&str, &String> =
        keys.iter().map(|k| k.as_str()).zip(tokens).collect();
    let covered = manifests.len() + stubs.len();
    let manifest_tokens: Option<Vec<String>> = manifests
        .iter()
        .map(|m| by_key.get(target_key_of(&m.package).as_str()).map(|t| (*t).clone()))
        .collect();
    let stub_keys: Option<Vec<String>> = stubs
        .iter()
        .map(|s| Some(target_key_of(&s.package)).filter(|k| by_key.contains_key(k.as_str())))
        .collect();
    let (Some(manifest_tokens), Some(stub_keys)) = (manifest_tokens, stub_keys) else {
        return Ok(Err("publishes a resolve-index naming manifests the current set does not".into()));
    };
    // A duplicate would make the count agree while a key goes unnamed, and an
    // unnamed sibling subpkg reads as shed.
    let mut seen = std::collections::HashSet::new();
    let all_keys = manifests.iter().map(|m| target_key_of(&m.package)).chain(stub_keys.iter().cloned());
    if !all_keys.into_iter().all(|k| seen.insert(k)) {
        return Ok(Err("publishes a resolve-index naming a manifest twice".into()));
    }
    if covered != tokens.len() {
        return Ok(Err(format!(
            "publishes a resolve-index covering {covered} of {} current manifest(s)",
            tokens.len()
        )));
    }
    let skipped: Vec<index_codec::Skipped> = stubs
        .iter()
        .zip(stub_keys)
        .map(|(s, key)| index_codec::Skipped {
            schema: (s.reason == pkg_format::index::StubReason::TooNew).then_some(s.schema),
            key,
        })
        .collect();
    for k in skipped.iter().filter(|k| k.schema.is_none()) {
        crate::common::progress::eprint_line(format_args!(
            "warning: skipping manifest {} (a manifest schema this pkg has retired)",
            k.key
        ));
    }
    verbose::log(
        1,
        format!(
            "resolve-index {label}: {} manifest(s) from one {} target in {:.3}s",
            manifests.len(),
            units::bytes(bytes.len() as u64),
            t.elapsed().as_secs_f64()
        ),
    );
    if tokens.len() >= index_cache::MIN_MANIFESTS {
        index_cache::store(lookup, &manifest_tokens, &skipped, &manifests, label);
    }
    let mut idx = pkg_resolve::RepoIndex::new();
    for m in manifests {
        idx.insert(m);
    }
    Ok(Ok((idx, skipped)))
}

/// The `pkgs/...` key a header is published under, or an impossible key for
/// one that forms none (so it matches nothing in the current set).
fn target_key_of(p: &pkg_format::PackageHeader) -> String {
    repo_layout::pkgs_target_key(&p.name, &p.subpkg, &p.version, p.release.into(), &p.arch)
        .unwrap_or_default()
}

const RESOLVE_INDEX_KEY: &str = "metadata/resolve-index";
const RESOLVE_INDEX_V2_KEY: &str = "metadata/resolve-index.v2";

/// Verified bytes for one target, cache-first, the same way the per-manifest
/// walk gets them: the signed view names the sha256, the cache is addressed
/// by it, and a mismatching entry is discarded rather than trusted.
fn target_bytes_cached(
    client: &pkg_fetch_blob::TufClient,
    key: &str,
    target: &pkg_tuf::TargetFile,
) -> Result<Vec<u8>, Error> {
    if let Some(sha) = target.hashes.get("sha256") {
        if let Ok(path) = repo_layout::data_path(&cache::targets_dir(), sha) {
            if let Ok(bytes) = std::fs::read(&path) {
                if &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)) == sha {
                    cache::touch(
                        &path,
                        path.metadata().ok().and_then(|m| m.modified().ok()),
                        cache::TARGET_TTL,
                    );
                    return Ok(bytes);
                }
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    // By the entry, not by the key: the caller may have resolved it out of
    // current.json, and targets.json no longer names pkg-meta to re-resolve
    // it through.
    let bytes = client
        .fetch_target_entry(key, target)
        .map_err(|e| Error::Resolve(format!("fetch {key}: {e}")))?;
    if let Some(sha) = target.hashes.get("sha256") {
        if let Ok(path) = repo_layout::data_path(&cache::targets_dir(), sha) {
            let _ = cache::write_unsynced(&path, &bytes);
        }
    }
    Ok(bytes)
}

/// Put every key's verified bytes within local reach, fetching the ones the
/// cache does not already hold. Returns the per-key sources in `keys` order
/// and how many had to be fetched.
///
/// Sequential on purpose: this is the only part that touches the network, and
/// fanning 19,000 concurrent GETs at a repo to save a warm-cache run that
/// issues none of them is a bad trade for whoever is serving it.
fn ensure_cached(
    client: &pkg_fetch_blob::TufClient,
    enumeration: &Enumeration<'_>,
    keys: &[&String],
    dir: &std::path::Path,
    label: &str,
) -> Result<(Vec<TargetBytes>, usize), Error> {
    let mut out = Vec::with_capacity(keys.len());
    let mut fetched = 0usize;
    let mut steps = progress::steps(format!("metadata {label}"), keys.len());
    for key in keys {
        let sha = target_cache_path(enumeration, key, dir);
        if let Some((sha, path)) = &sha {
            // metadata() rather than is_file(): the same stat answers both
            // "is it here" and "is it close enough to expiry to touch".
            if let Ok(meta) = path.metadata() {
                if meta.is_file() {
                    cache::touch(path, meta.modified().ok(), cache::TARGET_TTL);
                    out.push(TargetBytes::Cached(path.clone(), sha.clone()));
                    steps.tick();
                    continue;
                }
            }
        }
        // Only a 404 is survivable: a hash mismatch or an unreachable repo
        // still fails the command.
        let bytes = match enumeration.fetch(client, key) {
            Ok(bytes) => bytes,
            Err(pkg_fetch_blob::Error::NotFound { url, .. }) => {
                out.push(TargetBytes::Missing(url));
                steps.tick();
                continue;
            }
            Err(e) => return Err(Error::Resolve(format!("fetch {key}: {e}"))),
        };
        fetched += 1;
        // A cache that cannot be written is not an error -- a read-only or
        // full HOME still has to run pkg -- so the bytes ride along in memory
        // instead. Normally nothing takes this branch and memory stays flat.
        out.push(match &sha {
            Some((sha, path)) if cache::write_unsynced(path, &bytes).is_ok() => {
                TargetBytes::Cached(path.clone(), sha.clone())
            }
            _ => TargetBytes::Held(bytes),
        });
        steps.tick();
    }
    Ok((out, fetched))
}

/// Where `key`'s verified bytes live in the target cache, and the sha256 the
/// enumeration pins them at. `None` when the target carries no sha256.
fn target_cache_path(
    enumeration: &Enumeration<'_>,
    key: &str,
    dir: &std::path::Path,
) -> Option<(String, std::path::PathBuf)> {
    let sha = enumeration.target(key)?.hashes.get("sha256")?;
    let path = repo_layout::data_path(dir, sha).ok()?;
    Some((sha.clone(), path))
}

/// [`target_cache_path`], only if the bytes are already there.
fn cached_target(
    enumeration: &Enumeration<'_>,
    key: &str,
    dir: &std::path::Path,
) -> Option<std::path::PathBuf> {
    target_cache_path(enumeration, key, dir)
        .map(|(_, p)| p)
        .filter(|p| p.is_file())
}

/// Read, verify and parse each source, in `sources` order, across the same
/// thread pool the local index build uses. Returns the manifest and the byte
/// count it was parsed from.
///
/// A cached entry is re-hashed against the sha256 `targets.json` pins it at.
/// That is what keeps the cache outside the trust boundary: a corrupted or
/// tampered entry fails here exactly as a tampered download would, and is
/// dropped rather than believed.
/// Why a target did not parse, and the manifest schema it is in when that is
/// why.
type ParseFailure = (String, Option<u32>);

fn parse_targets(
    sources: &[TargetBytes],
    facet: repo::Facet,
) -> Vec<Result<(pkg_format::Manifest, u64), ParseFailure>> {
    let n = sources.len();
    let workers = std::thread::available_parallelism()
        .map_or(1, |w| w.get())
        .min(n.max(1));
    if n < 64 || workers < 2 {
        return sources.iter().map(|s| parse_one_target(s, facet)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    type Parsed = Result<(pkg_format::Manifest, u64), ParseFailure>;
    let per_worker: Vec<Vec<(usize, Parsed)>> =
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut mine = Vec::new();
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= n {
                                return mine;
                            }
                            mine.push((i, parse_one_target(&sources[i], facet)));
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("target parse worker panicked"))
                .collect()
        });
    let mut out: Vec<Option<Parsed>> =
        (0..n).map(|_| None).collect();
    for (i, r) in per_worker.into_iter().flatten() {
        out[i] = Some(r);
    }
    out.into_iter()
        .map(|r| r.expect("every index was assigned exactly once"))
        .collect()
}

fn parse_one_target(
    src: &TargetBytes,
    facet: repo::Facet,
) -> Result<(pkg_format::Manifest, u64), ParseFailure> {
    let bytes = match src {
        TargetBytes::Held(b) => std::borrow::Cow::Borrowed(b.as_slice()),
        TargetBytes::Missing(url) => return Err((format!("not found at {url}"), None)),
        TargetBytes::Cached(path, sha) => {
            let b = std::fs::read(path).map_err(|e| (format!("{}: {e}", path.display()), None))?;
            let got = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&b));
            if &got != sha {
                // Not an error to propagate: the entry is simply not what it
                // claims, so it is discarded and re-fetched next run.
                let _ = std::fs::remove_file(path);
                return Err((
                    format!("cached target {} hashes to {got}, not the {sha} targets.json pins", path.display()),
                    None,
                ));
            }
            std::borrow::Cow::Owned(b)
        }
    };
    let len = bytes.len() as u64;
    repo::parse_facet(&bytes, facet).map(|m| (m, len)).map_err(|e| {
        let schema = match e {
            pkg_format::Error::SchemaTooNew { found, .. } => Some(found),
            _ => None,
        };
        (e.to_string(), schema)
    })
}

#[cfg(test)]
mod version_pin_tests {
    use super::reject_version_pins;

    #[test]
    fn a_plain_selection_is_accepted() {
        let specs: Vec<String> = ["bash", "openssh/server", "+sys"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(reject_version_pins(&specs).is_ok());
        assert!(reject_version_pins(&[]).is_ok());
    }

    /// The message has to name the offending spec and point at install, or
    /// the operator is left guessing which of twenty entries is wrong.
    #[test]
    fn a_pinned_spec_is_refused_and_named() {
        let specs = vec!["bash".to_string(), "coreutils=9.11".to_string()];
        let err = reject_version_pins(&specs).expect_err("should refuse");
        let msg = format!("{err}");
        assert!(msg.contains("coreutils=9.11"), "{msg}");
        assert!(msg.contains("pkg install"), "{msg}");
        // and it must not blame the spec that was fine
        assert!(!msg.contains("bash,"), "{msg}");
    }

    #[test]
    fn every_pinned_spec_is_reported_not_just_the_first() {
        let specs = vec!["a=1".to_string(), "b".to_string(), "c=2".to_string()];
        let msg = format!("{}", reject_version_pins(&specs).expect_err("refuse"));
        assert!(msg.contains("a=1") && msg.contains("c=2"), "{msg}");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn skipped_keys_fold_to_names_with_their_newest_schema() {
        let skip = |key: &str, schema| index_codec::Skipped { key: key.into(), schema };
        let got = super::names_of_keys(&[
            skip("pkgs/foo/bin/1/1/x86_64/pkg-meta", None),
            skip("pkgs/foo/lib/1/1/x86_64/pkg-meta", Some(3)),
            skip("pkgs/foo/doc/1/1/x86_64/pkg-meta", Some(2)),
            skip("pkgs/bar/bin/1/1/x86_64/pkg-meta", None),
            skip("not a pkgs key", Some(9)),
        ]);
        assert_eq!(
            got.into_iter().collect::<Vec<_>>(),
            vec![("bar".to_string(), None), ("foo".to_string(), Some(3))]
        );
    }

    #[test]
    fn only_a_command_scoped_to_pkg_is_a_self_upgrade() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(super::is_self_upgrade(&v(&["pkg"])));
        assert!(super::is_self_upgrade(&v(&["pkg/bin", "pkg/data"])));
        assert!(!super::is_self_upgrade(&v(&[])), "a bare upgrade is everything");
        assert!(!super::is_self_upgrade(&v(&["pkg", "openssl"])));
        assert!(!super::is_self_upgrade(&v(&["pkgconf"])));
        assert!(!super::is_self_upgrade(&v(&["+base"])));
    }

    fn needs(pkg_published: bool) -> super::NeedsNewer {
        super::NeedsNewer {
            names: [("foo".to_string(), 2), ("bar".to_string(), 3)].into_iter().collect(),
            repos: ["Third-Party".to_string()].into_iter().collect(),
            pkg_published,
            pkg_pinned: false,
            floor: None,
        }
    }

    fn floored(published: bool) -> super::NeedsNewer {
        super::NeedsNewer {
            pkg_published: true,
            floor: Some(super::Floor {
                min: super::min_pkg::PkgVersion(1, 1, 0),
                running: super::min_pkg::PkgVersion(1, 0, 6),
                repos: ["Common".to_string()].into_iter().collect(),
                published,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_floor_above_this_pkg_stops_like_an_unreadable_name() {
        let n = floored(true);
        assert!(n.blocks() && n.pkg_can_unblock());
        assert_eq!(n.line(), None, "no schema to speak of");
        assert_eq!(
            n.floor_line().unwrap(),
            "needs pkg 1.1.0 or later (this is 1.0.6) [Common] -- run: sudo pkg upgrade pkg"
        );
        let err = n.refuse().unwrap_err().to_string();
        for want in ["need pkg 1.1.0 or later", "this is pkg 1.0.6 (Common)", "nothing was changed", "Run: sudo pkg upgrade pkg"] {
            assert!(err.contains(want), "{want:?} missing: {err}");
        }
    }

    // A pkg published below the floor is an upgrade, but not a way past it.
    #[test]
    fn a_floor_no_published_pkg_meets_says_so() {
        let n = floored(false);
        assert!(n.blocks() && !n.pkg_can_unblock());
        assert!(n.floor_line().unwrap().ends_with("-- no pkg 1.1.0 or later is published yet"));
        let err = n.refuse().unwrap_err().to_string();
        assert!(err.contains("No pkg 1.1.0 or later is published yet, so nothing can be upgraded until one is"), "{err}");
        let pinned = super::NeedsNewer { pkg_pinned: true, ..floored(true) };
        assert!(pinned.floor_line().unwrap().ends_with("a local pin holds pkg: run: sudo pkg unpin pkg, then: sudo pkg upgrade pkg"));
    }

    #[test]
    fn a_floor_binds_only_a_pkg_below_it() {
        use super::min_pkg::{running, PkgVersion};
        let repos = || Some((PkgVersion(0, 0, 1), ["Common".to_string()].into_iter().collect()));
        assert_eq!(super::Floor::below(repos(), Some("9.9.9")), None, "this pkg is above 0.0.1");
        assert_eq!(super::Floor::below(None, Some("9.9.9")), None, "no floor stated, none applies");
        let r = running();
        let above = PkgVersion(r.0 + 1, 0, 0);
        let f = super::Floor::below(Some((above, Default::default())), Some(&above.to_string())).expect("below");
        assert!(f.published, "a pinned pkg at the floor meets it");
        let f = super::Floor::below(Some((above, Default::default())), Some(&r.to_string())).expect("below");
        assert!(!f.published, "a pinned pkg below the floor does not");
    }

    #[test]
    fn refusing_stops_on_any_name_and_says_why() {
        assert!(super::NeedsNewer::default().refuse().is_ok());
        let err = needs(true).refuse().unwrap_err().to_string();
        for want in [
            "2 package(s)",
            "schema 3",
            "bar, foo, from Third-Party",
            "nothing was changed",
            "Run: sudo pkg upgrade pkg",
            "sudo pkg repo disable <name>",
        ] {
            assert!(err.contains(want), "{want:?} missing: {err}");
        }
    }

    // A local pin on pkg does not make a published pkg disappear; it is what
    // has to go first.
    #[test]
    fn a_locally_pinned_pkg_is_named_as_the_obstacle() {
        let n = super::NeedsNewer { pkg_pinned: true, ..needs(true) };
        assert!(n.line().unwrap().ends_with("a local pin holds pkg: run: sudo pkg unpin pkg, then: sudo pkg upgrade pkg"));
        let err = n.refuse().unwrap_err().to_string();
        assert!(err.contains("A local pin holds pkg: run: sudo pkg unpin pkg"), "{err}");
        assert!(!err.contains("Pkg "), "the command name keeps its case: {err}");
    }

    // With the newest pkg already installed, "upgrade pkg" goes nowhere.
    #[test]
    fn with_no_newer_pkg_published_the_advice_says_so_instead() {
        let err = needs(false).refuse().unwrap_err().to_string();
        assert!(err.contains("No pkg that reads schema 3 is published yet, so nothing can be upgraded until one is"), "{err}");
        assert!(!err.contains("upgrade pkg"), "{err}");
        assert_eq!(
            needs(false).line().unwrap(),
            format!(
                "needs a newer pkg (schema 3, this pkg reads {}): bar, foo [Third-Party] -- no pkg that reads schema 3 is published yet",
                pkg_format::SCHEMA
            )
        );
    }

    #[test]
    fn the_needs_newer_line_names_every_package_and_the_fix() {
        assert_eq!(super::NeedsNewer::default().line(), None);
        assert_eq!(
            needs(true).line().unwrap(),
            format!(
                "needs a newer pkg (schema 3, this pkg reads {}): bar, foo [Third-Party] -- run: sudo pkg upgrade pkg",
                pkg_format::SCHEMA
            )
        );
    }

    use super::*;
    use pkg_resolve::PackageId;

    fn cached(signers: &str, version: u64, bytes: &[u8]) -> pkg_fetch_blob::CachedTarget {
        pkg_fetch_blob::CachedTarget {
            base_url: "https://r".into(),
            target_key: "metadata/sets.json".into(),
            timestamp_version: version,
            timestamp_signers: signers.into(),
            snapshot_sha256: String::new(),
            target_sha256: String::new(),
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn a_label_reads_whichever_cache_saw_the_later_timestamp() {
        let pick = |o, s| pick_newest(o, s).map(|c| c.bytes);
        assert_eq!(pick(Some(cached("k", 7, b"own")), Some(cached("k", 5, b"sys"))), Some(b"own".to_vec()));
        assert_eq!(pick(Some(cached("k", 5, b"own")), Some(cached("k", 7, b"sys"))), Some(b"sys".to_vec()));
        assert_eq!(pick(Some(cached("k", 7, b"own")), Some(cached("k", 7, b"sys"))), Some(b"sys".to_vec()));
        assert_eq!(pick(Some(cached("k", 7, b"own")), None), Some(b"own".to_vec()));
        assert_eq!(pick(None, Some(cached("k", 1, b"sys"))), Some(b"sys".to_vec()));
        assert_eq!(pick(None, None), None);
    }

    #[test]
    fn across_a_timestamp_rotation_the_system_cache_wins() {
        let got = pick_newest(Some(cached("old", 900, b"own")), Some(cached("new", 3, b"sys")));
        assert_eq!(got.map(|c| c.bytes), Some(b"sys".to_vec()));
    }

    #[test]
    fn a_pin_file_that_cannot_be_read_is_an_error_not_the_next_tier() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("provisional_pins.json"), br#"{"pins":{}}"#).unwrap();
        std::fs::write(meta.join("pins.json"), b"truncated {").unwrap();
        let e = local_pins(tmp.path(), false).unwrap_err().to_string();
        assert!(e.contains("pins.json"), "{e}");
        std::fs::remove_file(meta.join("pins.json")).unwrap();
        std::fs::create_dir(meta.join("pins.json")).unwrap();
        assert!(local_pins(tmp.path(), false).is_err(), "EISDIR read as no blessed tier");
        // Asking for the staged tier never reads the blessed file.
        assert_eq!(local_pins(tmp.path(), true).unwrap(), Some(chain::Pins::new()));
        std::fs::remove_dir(meta.join("pins.json")).unwrap();
        assert_eq!(local_pins(tmp.path(), false).unwrap(), Some(chain::Pins::new()));
    }

    #[test]
    fn the_chain_takes_its_pins_from_the_tier_the_index_was_built_from() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("pins.json"), br#"{"pins":{"m4":{"version":"1.4","release":1}}}"#)
            .unwrap();
        std::fs::write(
            meta.join("provisional_pins.json"),
            br#"{"pins":{"m4":{"version":"1.4","release":2}}}"#,
        )
        .unwrap();
        for (provisional, release) in [(false, 1), (true, 2)] {
            let (repo, _) =
                local_chain_repo("x".into(), tmp.path(), provisional, repo::Facet::Resolve)
                    .unwrap();
            assert_eq!(repo.pins["m4"], ("1.4".to_string(), release));
        }
        std::fs::remove_file(meta.join("pins.json")).unwrap();
        std::fs::create_dir(meta.join("pins.json")).unwrap();
        assert!(
            repo::load_current_tiered(tmp.path(), false, repo::Facet::Resolve).is_err(),
            "an unreadable blessed tier is not the staged one"
        );
    }

    #[test]
    fn local_consumes_reports_its_edges_and_no_network_source() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("provisional_pins.json"),
            br#"{"consumes":["Base"]}"#,
        )
        .unwrap();
        let (edges, source) = src_consumes(&RepoSrc::Local(tmp.path().to_path_buf()), None);
        assert_eq!(edges, vec!["Base".to_string()]);
        // A local read is not network work, so it must not be reported as a
        // cache hit either: only a Remote answers that question.
        assert_eq!(source, None);
    }

    #[test]
    fn a_repo_with_no_pin_file_consumes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (edges, source) = src_consumes(&RepoSrc::Local(tmp.path().to_path_buf()), None);
        assert!(edges.is_empty());
        assert_eq!(source, None);
    }

    #[test]
    fn attested_edge_drops_unconfigured_repos() {
        let configured: std::collections::BTreeSet<&str> = ["Base", "Common"].into_iter().collect();
        // Common attests [Base, Buildroot-3.4]; Buildroot is build-only and
        // never client-configured, so it is dropped and Base is kept.
        assert_eq!(
            attested_among_configured(
                &["Base".to_string(), "Buildroot-3.4".to_string()],
                &configured,
            ),
            Some(vec!["Base".to_string()])
        );
        // An edge naming only unconfigured repos yields None so the caller
        // keeps the config's own consumes rather than blanking the edge.
        assert_eq!(
            attested_among_configured(&["Buildroot-3.4".to_string()], &configured),
            None
        );
    }

    #[test]
    fn refuse_ambiguous_errs_on_recorded_id_and_passes_others() {
        let id = PackageId::new("openssl", "bin");
        let mut ambiguous = std::collections::BTreeMap::new();
        ambiguous.insert(
            id.clone(),
            vec!["3.5.6-1".to_string(), "4.0.1-1".to_string()],
        );
        let cr = CurrentRepo {
            index: pkg_resolve::RepoIndex::new(),
            ambiguous,
            needs_newer: Default::default(),
        };
        match refuse_ambiguous(&cr, &id) {
            Err(Error::AmbiguousCurrent {
                name,
                subpkg,
                count,
                versions,
            }) => {
                assert_eq!(name, "openssl");
                assert_eq!(subpkg, "bin");
                assert_eq!(count, 2);
                assert!(versions.contains("3.5.6-1") && versions.contains("4.0.1-1"));
            }
            other => panic!("expected AmbiguousCurrent, got {other:?}"),
        }
        assert!(refuse_ambiguous(&cr, &PackageId::new("libfoo", "bin")).is_ok());
    }

    #[test]
    fn current_repo_local_empty_dir_has_no_ambiguity() {
        let tmp = tempfile::tempdir().unwrap();
        let cr = current_repo(&Ctx::for_test(tmp.path()), repo::Facet::Full).unwrap();
        assert!(cr.ambiguous.is_empty());
        assert_eq!(cr.index.ids().count(), 0);
    }
}
