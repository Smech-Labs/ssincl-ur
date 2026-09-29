pub mod cache;
pub mod chain;
pub mod collapse;
pub mod composition_toml;
pub mod config;
pub mod confirm;
pub mod depgraph;
pub mod full_manifests;
pub mod glob;
pub mod index_cache;
pub mod index_codec;
pub mod offline_pins;
pub mod pins;
pub mod progress;
pub mod repo;
pub mod repos;
pub mod roots;
pub mod sets;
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
    let inner = payload_store_uncached(ctx)?;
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
    let remote = store::MultiHttpStore { stores };
    // `--repo-url` overrides the configured set, so this only ever sees the
    // local repos of a configured chain that also has remote ones.
    let dirs = local_payload_dirs(ctx);
    if !ctx.repo_url.is_empty() || dirs.is_empty() {
        return Ok(Box::new(remote));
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

/// The repo's *current* index, for commands that build an artifact.
///
/// An artifact -- an image, a slice, an OCI layer, an offline bundle -- is
/// something someone will later run and update, so it must be built from the
/// same set that consumer will resolve against: `pins.json`, then
/// `provisional_pins.json`, then the `targets.json` pointer, then
/// sole-or-refuse ([`repo::load_current_tiered`], per `docs/design/repo.md`).
///
/// This exists separately from [`repo_index_for`] because that seam serves
/// interactive commands and has a history mode; an artifact build never wants
/// history. Building from the `pkgs/` tree walk instead indexes every artifact
/// the repo has ever published rather than the set it currently offers --
/// observed putting `coreutils/lib 9.7` beside `coreutils/bin 9.11`, an
/// obsolete subpkg no pointer names, whose presence makes the artifact fight
/// its own first update.
///
/// A pointerless repo holding one id at several coexisting N-V-Rs is refused
/// by name rather than resolved by comparison: picking a maximum over the
/// content store is exactly what the pointer discipline forbids.
pub fn current_index(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    // A configured chain answers this itself, with name-level shadowing and
    // each repo's own pin map -- the same path the interactive commands take.
    if !ctx.configured.is_empty() {
        return Ok(build_chain(ctx, false, facet)?.shadowed_index());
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

/// Build the [`pkg_resolve::RepoIndex`] backing `ctx`'s repo
/// discovery.
///
/// Routing rules:
///
/// - `ctx.repo_url = Some(url)` + `ctx.tuf_root = Some(path)`
///   -> TUF discovery. Loads the root from `path`, builds a
///   [`pkg_fetch_blob::TufClient`], calls [`TufClient::refresh`],
///   walks every `pkgs/<...>/pkg-meta` target key, fetches +
///   verifies each, parses with `pkg_format::parse`, and inserts
///   into a fresh [`RepoIndex`].
///
/// - `ctx.repo_url = Some(url)` + `ctx.tuf_root = None`
///   -> [`Error::InvalidArg`]. `--repo-url` for blob fetches is
///   fine without `--tuf-root`, but if the operator is asking
///   for *manifest* discovery from a remote there must be a
///   trust anchor.
///
/// - `ctx.repo_url = None` + `ctx.tuf_root = Some(_)`
///   -> [`Error::InvalidArg`]. A trust anchor with no remote
///   to anchor against is a misconfiguration.
///
/// - both `None` -> local FS via [`repo::load(&ctx.repo_dir)`].
///   Same behaviour as the pre-TUF slice.
pub fn repo_index_for(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    repo_index_inner(ctx, facet)
}

/// A current-only repo index plus any pointerless ambiguity (see
/// [`repo::load_current`]). The remote/TUF and misconfiguration arms never
/// carry ambiguity -- the signed pointer is authoritative there -- so
/// `ambiguous` is empty for them.
pub struct CurrentRepo {
    pub index: pkg_resolve::RepoIndex,
    pub ambiguous: std::collections::BTreeMap<pkg_resolve::PackageId, Vec<String>>,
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
        });
    }
    // Chain-backed: per-repo pins and name-level shadowing. Every command
    // resolves against the same view -- install and search reading a
    // different repo set from upgrade is how `pkg install` ended up looking
    // at an empty /var/lib/pkg/repo while repos.d was configured.
    Ok(CurrentRepo {
        index: build_chain(ctx, false, facet)?.shadowed_index(),
        ambiguous: std::collections::BTreeMap::new(),
    })
}

/// No repo flags and no configured repos: the single local `--repo` dir.
fn is_bare_local(ctx: &Ctx) -> bool {
    ctx.repo_url.is_empty() && ctx.tuf_root.is_empty() && ctx.configured.is_empty()
}

/// Like [`current_repo`], but tiered for `pkg upgrade`: the local-FS pointer
/// honors the documented client order `pins.json` (blessed) ->
/// `provisional_pins.json` (staged) -> `targets.json` -> sole-or-refuse.
/// `provisional = true` deliberately skips the blessed tier and converges onto
/// the staged leading edge (`pkg upgrade --provisional`).
///
/// The remote/TUF arm resolves through the signed `targets.json` pointer, which
/// repo-server re-rolls to the current (provisional) pin set on every
/// registry-pin change -- so for a stage repo that carries no blessed
/// `pins.json`, `targets.json` already answers "current" and provisional and
/// blessed coincide. Fetching a distinct blessed `pins.json` over TUF and
/// selecting from `archive.json` is a follow-up; the signed pointer stays
/// authoritative here.
pub fn current_repo_for_upgrade(
    ctx: &Ctx,
    provisional: bool,
    facet: repo::Facet,
) -> Result<CurrentRepo, Error> {
    if ctx.repo_url.is_empty() && ctx.tuf_root.is_empty() {
        let l = interp_answerable(
            facet,
            |f| repo::load_current_tiered(&ctx.repo_dir, provisional, f),
            |l| vec![&l.index],
        )?;
        Ok(CurrentRepo {
            index: l.index,
            ambiguous: l.ambiguous,
        })
    } else {
        Ok(CurrentRepo {
            index: repo_index_inner(ctx, facet)?,
            ambiguous: std::collections::BTreeMap::new(),
        })
    }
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

fn repo_index_inner(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    interp_answerable(facet, |f| repo_index_uncheck(ctx, f), |idx| vec![idx])
}

fn repo_index_uncheck(ctx: &Ctx, facet: repo::Facet) -> Result<pkg_resolve::RepoIndex, Error> {
    if !is_bare_local(ctx) {
        return Ok(build_chain(ctx, false, facet)?.shadowed_index());
    }
    match (ctx.repo_url.is_empty(), ctx.tuf_root.is_empty()) {
        // Local FS: honors the `metadata/targets.json` pointer when present,
        // else resolves each name by sole-or-refuse (never max over the
        // on-disk tree).
        (true, true) => {
            // The single seam every bare-local command passes through. It is
            // instrumented here rather than in each command because "which
            // index did we build, and what did it cost" is the same question
            // for install, search, query and list alike.
            let p = verbose::phase(format!("repo local {} (current)", ctx.repo_dir.display()));
            let idx = repo::load_current(&ctx.repo_dir, facet)?.index;
            p.done_with(index_detail(&idx));
            Ok(idx)
        }
        (false, true) => Err(Error::InvalidArg(
            "--repo-url is set but --tuf-root is not; \
             remote manifest discovery needs an operator-supplied trust root"
                .into(),
        )),
        (true, false) => Err(Error::InvalidArg(
            "--tuf-root is set but --repo-url is not; \
             the trust root only applies to a remote repo"
                .into(),
        )),
        // One --repo-url + --tuf-root pair per stage repo, paired by
        // position. Each pair builds a per-repo index exactly as the
        // single-remote path always has; the indexes are unioned so the
        // resolver picks the newest release across the composed repos.
        (false, false) => {
            if ctx.repo_url.len() != ctx.tuf_root.len() {
                return Err(Error::InvalidArg(format!(
                    "{} --repo-url but {} --tuf-root; each --repo-url needs a \
                     positionally-paired --tuf-root",
                    ctx.repo_url.len(),
                    ctx.tuf_root.len()
                )));
            }
            let mut per_repo = Vec::with_capacity(ctx.repo_url.len());
            for (url, root_path) in ctx.repo_url.iter().zip(&ctx.tuf_root) {
                per_repo.push(remote_index_one(url, url, root_path, facet)?.0);
            }
            Ok(union(per_repo))
        }
    }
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
    interp_answerable(
        facet,
        |f| build_chain_inner(ctx, provisional, f),
        |c| c.repos.iter().map(|r| &r.index).collect(),
    )
}

/// Build at `facet`, and build again at [`repo::Facet::Full`] if the result
/// carries an `interp:` require the resolve facet cannot answer.
///
/// Every index builder goes through here rather than each checking for
/// itself. The bare-local arms of [`current_repo`], [`current_repo_for_upgrade`]
/// and [`current_index`] originally did not check at all, so `pkg install`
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
        // One repo's chain says nothing about another's: separate trust roots,
        // separate timestamp/snapshot/targets, separate indexes. Walking them
        // in sequence meant a chain cost the SUM of its repos' round trips --
        // 13.8s for Common plus 8.4s for Base on a cold ur-thinkpad, when the
        // two could have overlapped.
        //
        // Ordering is unaffected: results come back in `configured` order, and
        // the attested re-order below runs afterwards on the assembled set
        // exactly as before. What does change is `-vv`, where two repos'
        // phase lines now interleave -- which is the truth about what is
        // happening rather than a reporting bug.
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
        eprintln!(
            "warning: this repo chain spans {} product lines ({}). Packages \
             will resolve across builds that were never made or tested \
             together. Expected only while migrating between streams.",
            streams.len(),
            streams.join(", "),
        );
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
    let incomplete = current.ambiguous.into_keys().map(|id| id.name).collect();
    p.done_with(index_detail(&index));
    let meta = dir.join("metadata");
    let pins = local_pins(&meta, provisional)?.unwrap_or_else(|| chain::pins_from_index(&index));
    let pins_bytes = std::fs::read(meta.join("provisional_pins.json")).ok();
    let consumes = pins_bytes
        .as_deref()
        .map(chain::parse_consumes)
        .unwrap_or_default();
    let stream = pins_bytes.as_deref().and_then(chain::parse_stream);
    let sets = read_sets(&meta.join("sets.json"));
    Ok((
        chain::ChainRepo {
            name,
            index,
            pins,
            sets,
            stream,
            incomplete,
        },
        consumes,
    ))
}

/// A local repo's pins: blessed `pins.json` unless `provisional`, else the
/// staged `provisional_pins.json`. `None` only when neither file exists; one
/// that cannot be read or parsed is an error, never a missing tier.
fn local_pins(meta: &std::path::Path, provisional: bool) -> Result<Option<chain::Pins>, Error> {
    if !provisional {
        if let Some(p) = read_pins(&meta.join("pins.json"))? {
            return Ok(Some(p));
        }
    }
    read_pins(&meta.join("provisional_pins.json"))
}

fn read_pins(path: &std::path::Path) -> Result<Option<chain::Pins>, Error> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(Error::Io { path: path.to_path_buf(), source }),
    };
    chain::parse_pins(&bytes).map(Some).ok_or_else(|| Error::Manifest {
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
    let cache = listing_cache();
    let mut owners = std::collections::BTreeMap::new();
    for (name, src) in ordered_repo_srcs_cached(ctx, Some(&cache))? {
        // Per repo, not per chain: an unreachable Common must not cost the
        // caller Base's names too.
        match owner_names(&src, Some(&cache)) {
            Ok(names) => {
                for pkg in names {
                    owners.entry(pkg).or_insert_with(|| name.clone());
                }
            }
            Err(e) => eprintln!("warning: {name}: no repo attribution ({e})"),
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

/// Each configured repo's published `sets.json`, highest precedence first, in
/// the same order [`build_chain`] would produce -- but reading metadata only,
/// never a manifest index. The cheap counterpart to `chain.merged_sets()` for
/// the one question the `pkg list` set overlay asks of the chain: which sets exist, and
/// which repos define them.
pub fn repo_sets(ctx: &Ctx) -> Result<Vec<(String, pkg_set::SetsJson)>, Error> {
    let cache = listing_cache();
    let mut out = Vec::new();
    for (name, src) in ordered_repo_srcs_cached(ctx, Some(&cache))? {
        let sets = match &src {
            RepoSrc::Local(dir) => read_sets(&dir.join("metadata").join("sets.json")),
            RepoSrc::Remote { url, root } => {
                match remote_sets_cached(url, root, Some(&cache), true) {
                    Ok(b) => b
                        .and_then(|b| {
                            pkg_set::SetsJson::from_json(&String::from_utf8_lossy(&b)).ok()
                        })
                        .unwrap_or_default(),
                    Err(e) => {
                        eprintln!("warning: {name}: no set metadata ({e})");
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
        for cfg in &mut cfgs {
            let p = verbose::phase(format!("consumes {}", cfg.name));
            let (attested, source) = src_consumes(&src_of_cfg(cfg)?, cache);
            match source {
                Some(s) => p.done_with(format!("{} edge(s) [{s:?}]", attested.len())),
                None => p.done_with(format!("{} edge(s)", attested.len())),
            }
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
fn owner_names(
    src: &RepoSrc,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
) -> Result<Vec<String>, Error> {
    match src {
        RepoSrc::Local(dir) => {
            if let Some(pins) = local_pins(&dir.join("metadata"), false)? {
                return Ok(pins.into_keys().collect());
            }
            Ok(list_pkg_names(&dir.join("pkgs")))
        }
        RepoSrc::Remote { url, root } => {
            Ok(
                remote_metadata_cached(url, root, cache, repo_server_pins_key(), true)?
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

fn remote_chain_repo(
    name: String,
    url: &str,
    root_path: &std::path::Path,
    facet: repo::Facet,
) -> Result<(chain::ChainRepo, Vec<String>), Error> {
    let (index, incomplete) = remote_index_one(&name, url, root_path, facet)?;
    // The pin file is a hash-pinned target, so it and the consume edge it
    // carries arrive verified through the same signature chain as the
    // manifests. A repo that predates it falls back to the pointer-derived
    // current set and no edge.
    let raw = remote_pins_bytes(url, root_path)?;
    let pins = raw
        .as_deref()
        .and_then(chain::parse_pins)
        .unwrap_or_else(|| chain::pins_from_index(&index));
    let consumes = raw
        .as_deref()
        .map(chain::parse_consumes)
        .unwrap_or_default();
    let stream = raw.as_deref().and_then(chain::parse_stream);
    let sets = remote_sets_bytes(url, root_path)?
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
        },
        consumes,
    ))
}

/// Fetch a repo's `metadata/sets.json` as a hash-pinned TUF target, verified
/// through the same signature chain as pins and manifests. `None` when the
/// repo publishes no sets target (it predates sets, or defines none).
fn remote_sets_bytes(url: &str, root_path: &std::path::Path) -> Result<Option<Vec<u8>>, Error> {
    remote_sets_cached(url, root_path, None, false)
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

fn remote_pins_bytes(url: &str, root_path: &std::path::Path) -> Result<Option<Vec<u8>>, Error> {
    Ok(remote_pins_cached(url, root_path, None)?.map(|(b, _)| b))
}

/// One TUF client per (repo URL, trust root) for the life of the process.
///
/// A client pins the snapshot it first verified, so sharing one across a
/// command's reads is what makes them coherent: the repo column, the consume
/// edge and the set overlay all describe the same instant, and a repo that
/// rolls mid-command cannot have two of its snapshots mixed. It is also what
/// makes the memo pay -- a listing reads four targets per repo, and building a
/// client each time meant four timestamp fetches.
///
/// Keyed on the root PATH as well as the URL: the trust anchor is half of a
/// client's identity, and one URL configured under two roots must not share a
/// snapshot. Process-wide is exactly one command, which is the intended
/// lifetime of a snapshot.
/// The repo's `archive.json` view, once per (url, root) per process.
///
/// It is a single hash-pinned target, but a large one -- 7.9 MiB for Common --
/// and the paths that need it ask repeatedly: an explicit-version install
/// The current set for one repo, memoized per process.
///
/// `FullManifests` asks for a target per selected package, about three times
/// each, and current.json is 4.2 MiB against Common -- so resolving it per
/// call would re-fetch megabytes per package. Same keying and lifetime as
/// [`tuf_archive`], for the same reason.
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
    let current = client
        .fetch_current(&view)
        .map_err(|e| Error::Resolve(format!("fetch current.json: {e}")))?
        .map(std::sync::Arc::new);
    map.insert(key, current.clone());
    Ok(current)
}

/// resolves against it and then goes back for each selected manifest. Same
/// keying and same lifetime rationale as [`tuf_client`].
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
/// A client is deliberately one snapshot ([`tuf_client`]), which is right for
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
        .with_metadata_cache(pkg_fetch_blob::MetadataCache::new(cache::metadata_dir()));
    // What this machine has already trusted for this repo, so a replayed older
    // set is refused rather than installed. Absent means first contact, which
    // is not something to refuse.
    let anchor = trust_state::Anchor::new(root_path, &root_bytes);
    if let Some(floor) = trust_state::load(url, &anchor) {
        client = client.with_trusted_versions(floor);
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
        trust_state::record(url, anchor, seen, client.effective_floor());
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
/// chain. `None` when the repo publishes no such target.
///
/// With a [`pkg_fetch_blob::MetadataCache`] the common case -- repo has not
/// rolled -- costs one 475-byte GET of `timestamp.json` instead of the whole
/// chain. Without one, the previous full-refresh behaviour, unchanged.
///
/// `tolerate_unreachable` additionally lets previously-verified bytes stand in
/// when the repo cannot be reached at all. Reserved for reads that *label*
/// output -- the `pkg list` repo column, its set overlay -- rather than decide
/// what to install. Those reads had no business failing a query about local
/// state because a network fetch failed, and an unreachable repo was being
/// treated worse than a repo that was never configured. It never covers a
/// verification failure; see [`unreachable`].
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
    Ok(optional_target(client.fetch_target_bytes(&view, key), key)?
        .map(|bytes| (bytes, pins::PinSource::Network)))
}

/// A target the verified view does not list is one the repo does not
/// publish; any other failure (5xx, timeout, a hash mismatch) says nothing
/// about what it publishes and must not be read as absence.
pub(crate) fn optional_target(
    r: Result<Vec<u8>, pkg_fetch_blob::Error>,
    key: &str,
) -> Result<Option<Vec<u8>>, Error> {
    match r {
        Ok(bytes) => Ok(Some(bytes)),
        Err(pkg_fetch_blob::Error::TargetMissing { .. }) => Ok(None),
        Err(e) => Err(Error::Resolve(format!("tuf: {key}: {e}"))),
    }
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
        let (map, backed, source) = src_pins(&src, cache, provisional)?;
        p.done_with(format!("{} pin(s) [{source:?}]", map.len()));
        repos.push(pins::PinnedRepo {
            name,
            pins: map,
            pin_backed: backed,
            source,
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

/// One repo's pin map, whether it published one at all, and where it came from.
fn src_pins(
    src: &RepoSrc,
    cache: Option<&pkg_fetch_blob::MetadataCache>,
    provisional: bool,
) -> Result<(chain::Pins, bool, pins::PinSource), Error> {
    match src {
        RepoSrc::Local(dir) => {
            // A remote repo serves only the staged file, so it needs no such
            // choice.
            match local_pins(&dir.join("metadata"), provisional)? {
                Some(p) => Ok((p, true, pins::PinSource::Local)),
                None => Ok((chain::Pins::new(), false, pins::PinSource::Local)),
            }
        }
        RepoSrc::Remote { url, root } => match remote_pins_cached(url, root, cache)? {
            Some((bytes, source)) => match chain::parse_pins(&bytes) {
                Some(p) => Ok((p, true, source)),
                None => Ok((chain::Pins::new(), false, source)),
            },
            None => Ok((chain::Pins::new(), false, pins::PinSource::Network)),
        },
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
        return Ok(CurrentRepo { index, ambiguous: current.ambiguous });
    }
    let mut idx = repo_index_uncheck(ctx, facet)?;
    for m in builds_of(ctx, facet, names)? {
        if idx.exact(&pkg_resolve::Selected::from_manifest(&m)).is_none() {
            idx.insert(m);
        }
    }
    Ok(CurrentRepo { index: idx, ambiguous: std::collections::BTreeMap::new() })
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
    for (label, src) in ordered_repo_srcs_cached(ctx, None)? {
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
    let keys: Vec<&String> = archive
        .pkg_meta_keys()
        .filter(|k| {
            repo_layout::parse_pkgs_target_key(k).is_some_and(|t| names.contains(&t.name))
        })
        .collect();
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
            Err(e) => eprintln!("warning: skipping unreadable manifest {k}: {e}"),
        }
    }
    Ok(out)
}

/// Build the [`RepoIndex`] for a single remote TUF repo -- verbatim the logic
/// the single-`--repo-url` path has always run.
fn remote_index_one(
    label: &str,
    url: &str,
    root_path: &std::path::Path,
    facet: repo::Facet,
) -> Result<(pkg_resolve::RepoIndex, std::collections::BTreeSet<String>), Error> {
    // Through the shared registry, not a fresh client: that is where the one
    // snapshot per command lives, and where the metadata cache is attached.
    // Building one here meant this path walked the whole chain every command
    // while every other reader was reusing it.
    let client = tuf_client(url, root_path)?;
    let view = client
        .refresh()
        .map_err(|e| Error::Resolve(format!("tuf refresh: {e}")))?;
    // The bounded current set as one hash-pinned target, when the repo
    // publishes it. A repo whose producer predates the split pins none and
    // answers None, which is the fallback rather than a failure.
    //
    // Through the content-addressed target cache, not TufClient::fetch_current:
    // that streams from the network every call, and this is 4.2 MiB against
    // Common on a path every index build takes. Cached, it is fetched once per
    // roll -- the same treatment the resolve index gets, and for the same
    // reason.
    let current = match view.target(pkg_fetch_blob::CURRENT_TARGET_KEY) {
        Some(target) => {
            let bytes =
                target_bytes_cached(&client, pkg_fetch_blob::CURRENT_TARGET_KEY, target)?;
            Some(
                pkg_fetch_blob::parse_target_map(&bytes, pkg_fetch_blob::CURRENT_TARGET_KEY)
                    .map_err(|e| Error::Resolve(format!("current.json: {e}")))?,
            )
        }
        None => None,
    };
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
/// content-addressed target cache and fetching only what is missing.
///
/// The cost this removes is the dominant one on any real network. A current
/// set is one GET per manifest -- 18,998 of them for Common -- issued
/// sequentially over a pooled connection, so the repo costs one round-trip
/// per package before a byte is parsed. Against localhost, where a round-trip
/// is free, that is still 3.8s of the 8.0s Common used to take.
///
/// Verification is unchanged. A `pkg-meta` is immutable once published
/// (`docs/design/repo.md`), so `targets.json` names the same sha256 for it
/// across every snapshot roll; that sha256 is the cache address, and the
/// bytes are re-hashed against the freshly-verified view before they are
/// parsed. Cache or network, a manifest reaches the index only by matching a
/// hash out of signed metadata.
fn index_cached(
    client: &pkg_fetch_blob::TufClient,
    enumeration: Enumeration<'_>,
    label: &str,
    url: &str,
    facet: repo::Facet,
) -> Result<(pkg_resolve::RepoIndex, std::collections::BTreeSet<String>), Error> {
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
    let mut lineage = index_cache::Key::new("tuf-targets", facet);
    lineage.push(url.as_bytes());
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
        match published_resolve_index(client, view, label, &lookup, &tokens)? {
            Ok(idx) => return Ok((idx, std::collections::BTreeSet::new())),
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
    for (k, r) in wanted.iter().zip(parsed) {
        match r {
            Ok((manifest, len)) => {
                tally.bytes += len;
                tally.count += 1;
                fresh.insert(*k, manifest);
            }
            // Same tolerance the local walk has: one malformed manifest must
            // not brick every command that reads this repo.
            Err(e) => eprintln!("warning: skipping unreadable manifest {k}: {e}"),
        }
    }

    // Order matters: RepoIndex::candidates reports insertion order, and
    // pkg_meta_keys is a sorted, deterministic walk -- so rebuilding in
    // `keys` order gives the same candidate lists whether a manifest was
    // reused or freshly parsed, and storing in that order means the next
    // decode replays it.
    let mut reusable = reusable.unwrap_or_default();
    let mut ordered: Vec<(String, pkg_format::Manifest)> = Vec::with_capacity(keys.len());
    let mut skipped: Vec<String> = Vec::new();
    for (k, t) in keys.iter().zip(&tokens) {
        match fresh.remove(*k).or_else(|| reusable.remove(t)) {
            Some(m) => ordered.push((t.clone(), m)),
            None => skipped.push((*k).clone()),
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

/// Package names of `pkgs/...` target keys. A key that does not parse as one
/// names no package this could hold back.
fn names_of_keys(keys: &[String]) -> std::collections::BTreeSet<String> {
    keys.iter()
        .filter_map(|k| repo_layout::parse_pkgs_target_key(k))
        .map(|t| t.name.to_string())
        .collect()
}

/// Build the whole index from the repo's published `metadata/resolve-index`,
/// if it has one and this build can use it.
///
/// This is the entire point of the artifact: a cold client goes from one GET
/// per current manifest -- 19,329 of them against Common, 114 MiB -- to one
/// GET of 2.84 MiB. The inner `Err` says why the index cannot answer; the
/// caller decides whether the per-manifest walk left is small enough to take
/// (see [`MAX_MANIFEST_WALK`]).
///
/// NOT A TRUST SHORTCUT. The index is a hash-pinned target inside the
/// freshly-refreshed, signature-verified `targets.json`, fetched and checked
/// against that pin like any other target. What it saves is round trips, not
/// verification. It IS a source change -- the manifests now come from an
/// artifact the publisher derived rather than from the pkg-meta files
/// themselves -- which is why the entry count is checked against the pointer
/// and a mismatch is not accepted.
fn published_resolve_index(
    client: &pkg_fetch_blob::TufClient,
    view: &pkg_fetch_blob::TufView,
    label: &str,
    lookup: &index_cache::Lookup,
    tokens: &[String],
) -> Result<Result<pkg_resolve::RepoIndex, String>, Error> {
    let Some(target) = view.target(repo_server_resolve_index_key()) else {
        return Ok(Err("publishes no resolve-index".into()));
    };
    let t = std::time::Instant::now();
    let bytes = match target_bytes_cached(client, repo_server_resolve_index_key(), target) {
        Ok(b) => b,
        // A repo that advertises an index but cannot serve it is a repo
        // problem, not a reason to fail a command the manifests can answer.
        Err(e) => return Ok(Err(format!("advertises a resolve-index it cannot serve ({e})"))),
    };
    let Some(manifests) = pkg_format::index::decode(&bytes) else {
        return Ok(Err(
            "publishes a resolve-index this build cannot read (a newer format?)".into(),
        ));
    };
    // The pointer says how many current manifests there are. An index that
    // does not cover them describes a different set than targets.json does,
    // and the manifests are the source of truth.
    if manifests.len() != tokens.len() {
        return Ok(Err(format!(
            "publishes a resolve-index covering {} of {} current manifest(s)",
            manifests.len(),
            tokens.len()
        )));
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
        index_cache::store(lookup, tokens, &[], &manifests, label);
    }
    let mut idx = pkg_resolve::RepoIndex::new();
    for m in manifests {
        idx.insert(m);
    }
    Ok(Ok(idx))
}

fn repo_server_resolve_index_key() -> &'static str {
    "metadata/resolve-index"
}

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
                    cache::touch_target(
                        &path,
                        path.metadata().ok().and_then(|m| m.modified().ok()),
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
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = repo_layout::atomic_write(&path, &bytes);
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
                    cache::touch_target(path, meta.modified().ok());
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
            Some((sha, path)) if store_target(path, &bytes).is_ok() => {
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

/// Write `bytes` to its content-addressed path via a temporary in the same
/// directory, so a reader never sees a half-written entry and two pkg
/// processes racing on the same target both end up with the right file.
fn store_target(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("target"),
        std::process::id()
    ));
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Read, verify and parse each source, in `sources` order, across the same
/// thread pool the local index build uses. Returns the manifest and the byte
/// count it was parsed from.
///
/// A cached entry is re-hashed against the sha256 `targets.json` pins it at.
/// That is what keeps the cache outside the trust boundary: a corrupted or
/// tampered entry fails here exactly as a tampered download would, and is
/// dropped rather than believed.
fn parse_targets(
    sources: &[TargetBytes],
    facet: repo::Facet,
) -> Vec<Result<(pkg_format::Manifest, u64), String>> {
    let n = sources.len();
    let workers = std::thread::available_parallelism()
        .map_or(1, |w| w.get())
        .min(n.max(1));
    if n < 64 || workers < 2 {
        return sources.iter().map(|s| parse_one_target(s, facet)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    type Parsed = Result<(pkg_format::Manifest, u64), String>;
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
    let mut out: Vec<Option<Result<(pkg_format::Manifest, u64), String>>> =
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
) -> Result<(pkg_format::Manifest, u64), String> {
    let bytes = match src {
        TargetBytes::Held(b) => std::borrow::Cow::Borrowed(b.as_slice()),
        TargetBytes::Missing(url) => return Err(format!("not found at {url}")),
        TargetBytes::Cached(path, sha) => {
            let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let got = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&b));
            if &got != sha {
                // Not an error to propagate: the entry is simply not what it
                // claims, so it is discarded and re-fetched next run.
                let _ = std::fs::remove_file(path);
                return Err(format!(
                    "cached target {} hashes to {got}, not the {sha} targets.json pins",
                    path.display()
                ));
            }
            std::borrow::Cow::Owned(b)
        }
    };
    let len = bytes.len() as u64;
    repo::parse_facet(&bytes, facet)
        .map(|m| (m, len))
        .map_err(|e| e.to_string())
}

/// Fold several per-repo indexes into one. `RepoIndex::insert` appends
/// candidates, so a package present in more than one repo keeps every
/// N-V-R and the resolver selects the newest across the union.
fn union<I: IntoIterator<Item = pkg_resolve::RepoIndex>>(indexes: I) -> pkg_resolve::RepoIndex {
    let mut merged = pkg_resolve::RepoIndex::new();
    for idx in indexes {
        for m in idx.manifests() {
            merged.insert(m.clone());
        }
    }
    merged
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
    use super::*;
    use pkg_resolve::PackageId;

    fn local_ctx(dir: &std::path::Path) -> Ctx {
        Ctx {
            state_root: dir.to_path_buf(),
            repo_dir: dir.to_path_buf(),
            payload_dir: dir.to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: std::path::PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: crate::common::confirm::Level::default(),
            license: crate::common::config::LicenseConfig::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }

    #[test]
    fn a_pin_file_that_cannot_be_read_is_an_error_not_the_next_tier() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("provisional_pins.json"), br#"{"pins":{}}"#).unwrap();
        std::fs::write(meta.join("pins.json"), b"truncated {").unwrap();
        let e = local_pins(&meta, false).unwrap_err().to_string();
        assert!(e.contains("pins.json"), "{e}");
        std::fs::remove_file(meta.join("pins.json")).unwrap();
        std::fs::create_dir(meta.join("pins.json")).unwrap();
        assert!(local_pins(&meta, false).is_err(), "EISDIR read as no blessed tier");
        // Asking for the staged tier never reads the blessed file.
        assert_eq!(local_pins(&meta, true).unwrap(), Some(chain::Pins::new()));
        std::fs::remove_dir(meta.join("pins.json")).unwrap();
        assert_eq!(local_pins(&meta, false).unwrap(), Some(chain::Pins::new()));
    }

    #[test]
    fn only_a_target_the_view_lacks_is_absent() {
        let missing = pkg_fetch_blob::Error::TargetMissing { key: "k".into() };
        assert_eq!(optional_target(Err(missing), "k").unwrap(), None);
        assert_eq!(optional_target(Ok(b"x".to_vec()), "k").unwrap(), Some(b"x".to_vec()));
        let other = pkg_fetch_blob::Error::TargetLengthMismatch { key: "k".into(), expected: 2, actual: 1 };
        assert!(optional_target(Err(other), "k").is_err());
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
        let cr = current_repo(&local_ctx(tmp.path()), repo::Facet::Full).unwrap();
        assert!(cr.ambiguous.is_empty());
        assert_eq!(cr.index.ids().count(), 0);
    }

    fn manifest(name: &str, ver: &str, release: u32) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "lib".into(),
                version: ver.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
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

    fn index_of(ms: &[pkg_format::Manifest]) -> pkg_resolve::RepoIndex {
        let mut idx = pkg_resolve::RepoIndex::new();
        for m in ms {
            idx.insert(m.clone());
        }
        idx
    }

    #[test]
    fn union_resolves_package_only_in_second_repo() {
        // Base holds only `audit/lib` at 4.1.4; Common holds `zlib/lib`. A
        // request for zlib must resolve against the union even though Base
        // alone cannot satisfy it -- the motivating cross-repo case.
        let base = index_of(&[manifest("audit", "4.1.4", 1)]);
        let common = index_of(&[manifest("zlib", "1.3.1", 1)]);
        let merged = union([base, common]);

        let id = PackageId::new("zlib", "lib");
        let goals = [pkg_resolve::Goal::Install(pkg_resolve::PackageSpec::any(
            id.clone(),
        ))];
        let closure = pkg_resolve::Resolver::from_repo(&merged)
            .resolve(&goals)
            .unwrap();
        assert!(
            closure
                .install
                .iter()
                .any(|s| s.id == id && s.version == "1.3.1"),
            "zlib from the second repo must resolve across the union: {:?}",
            closure.install
        );
    }

    #[test]
    fn union_picks_newest_release_of_name_in_both_repos() {
        // `audit/lib` exists in both repos at different releases; the union
        // keeps both candidates and the resolver selects the newer one.
        let base = index_of(&[manifest("audit", "4.1.4", 1)]);
        let common = index_of(&[manifest("audit", "4.1.5", 1)]);
        let merged = union([base, common]);

        let id = PackageId::new("audit", "lib");
        assert_eq!(merged.candidates(&id).len(), 2, "union keeps every N-V-R");

        let goals = [pkg_resolve::Goal::Install(pkg_resolve::PackageSpec::any(
            id.clone(),
        ))];
        let closure = pkg_resolve::Resolver::from_repo(&merged)
            .resolve(&goals)
            .unwrap();
        let sel = closure
            .install
            .iter()
            .find(|s| s.id == id)
            .expect("audit resolved");
        assert_eq!(sel.version, "4.1.5", "newest release wins across the union");
    }
}
