//! `pkg stage-update` -- pre-download the payloads an upgrade would install.
//!
//! The counterpart to `check-update`, and deliberately a separate verb.
//! Asking whether updates exist is cheap, read-only and unprivileged; pulling
//! them is none of those. One verb doing both would mean a timer that quietly
//! consumes disk and bandwidth on a metered link, so the operator opts into
//! the expensive half explicitly.
//!
//! Staging costs the full plan by nature -- payload digests live in the
//! manifests, and there is no way to know which bytes an upgrade needs
//! without resolving what it would do. That is fine here: this command exists
//! to spend time and bandwidth up front so the eventual `pkg upgrade` is fast
//! and works offline.
//!
//! Blobs land in the shared content-addressed cache, in the canonical repo
//! layout, which `payload_store_for` consults ahead of the network. Staged
//! bytes are still verified against the manifest digest at extraction time
//! like any other payload; nothing here is trusted for having been downloaded
//! earlier.
//!
//! ### Incremental
//!
//! Staging is keyed on the payload digest, so a second run re-fetches only
//! what actually changed: a repo that rolled one package of fifty costs one
//! blob, not fifty. Nothing already present and valid is downloaded again.
//!
//! "Valid" is load-bearing, and rests on two checks rather than one. Every
//! blob is hashed as it is written ([`stage_one`]), and a mismatch lands
//! nothing -- so the cache never contains bytes that were wrong on arrival,
//! including when staging from a local repo directory, which does no
//! verification of its own. A blob already on disk is then checked for later
//! damage before being reused ([`staged_ok`]): size by default, which catches
//! truncation for free, or a full re-hash under `--verify`.
//!
//! The plan is built the way `pkg upgrade` builds it: resolution reads the
//! repo's published resolve index, and only the manifests the plan touches
//! are read whole. Planning against file lists would cost one GET per
//! current pkg-meta, which is the walk the index exists to avoid.
//!
//! There is deliberately no resume within a blob. A partial download is not
//! trustworthy -- the digest is a property of the whole payload, not of a
//! prefix -- so a half-finished blob is worth nothing and is never published:
//! each one is streamed to a temp file and moved into place by a single
//! rename, complete or not at all. An interrupted download therefore restarts
//! that one payload; whole blobs already staged are kept, so the granularity
//! of a retry is one payload rather than the whole plan.
//!
//! ### Bounding it
//!
//! Staging pins bytes for a plan that may never be applied: the repo rolls
//! on, and what was staged is suddenly for an N-V-R nothing points at.
//! `--prune` is the answer -- it drops every staged blob the current plan
//! does not name. Without a periodic prune the cache grows without limit,
//! which is why the flag exists rather than an implicit eviction policy that
//! would have to guess at a disk budget.

use std::collections::BTreeSet;
use std::io::Read;

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};

use crate::cli::StageUpdateArgs;
use crate::cmd::{Ctx, Error};
use crate::common::subpkg::expand_installed;
use crate::common::{build_chain, cache, payload_store_uncached, progress, units, verbose};

pub fn run(ctx: &Ctx, args: StageUpdateArgs) -> Result<(), Error> {
    let plan = plan_for(ctx, &args)?;
    let wanted: Vec<(String, u64)> = plan
        .fetches
        .iter()
        .map(|f| (f.data_sha256.clone(), f.data_size))
        .collect();
    let dir = cache::blobs_dir(&ctx.state_root);

    if args.prune {
        let keep: BTreeSet<&str> = wanted.iter().map(|(s, _)| s.as_str()).collect();
        let (dropped, freed) = prune(&dir, &keep, args.dry_run)?;
        report_prune(ctx, dropped, freed, args.dry_run);
        return Ok(());
    }

    // Already-staged blobs are the whole point of running this twice: a repo
    // that rolled one package re-stages one blob, not the whole plan.
    let missing: Vec<(String, u64)> = wanted
        .iter()
        .filter(|(sha, size)| !staged_ok(&dir, sha, *size, args.verify))
        .cloned()
        .collect();
    let bytes: u64 = missing.iter().map(|(_, n)| n).sum();
    verbose::log(
        1,
        format!(
            "stage: {} package(s) in plan, {} already staged, {} to fetch",
            wanted.len(),
            wanted.len() - missing.len(),
            missing.len()
        ),
    );

    if args.dry_run {
        report_plan(ctx, missing.len(), wanted.len(), bytes, true);
        return Ok(());
    }

    let store = payload_store_uncached(ctx)?;
    // Only the ones actually being fetched: a second run that re-stages one
    // payload of fifty should count to one, not sit at 1/50.
    let staging: std::collections::BTreeSet<&str> =
        missing.iter().map(|(sha, _)| sha.as_str()).collect();
    progress::expect_fetches(
        &plan
            .fetches
            .iter()
            .filter(|f| staging.contains(f.data_sha256.as_str()))
            .cloned()
            .collect::<Vec<_>>(),
    );
    let (fetched, fetched_bytes) = stage_all(&*store, &dir, &missing)?;
    report_plan(ctx, fetched, wanted.len(), fetched_bytes, false);
    Ok(())
}

/// The plan `pkg upgrade` would apply, which is where the payload digests
/// come from. Mirrors upgrade's goal construction so the staged set is the
/// set that will actually be needed.
fn plan_for(ctx: &Ctx, args: &StageUpdateArgs) -> Result<pkg_install::Plan, Error> {
    let chain = build_chain(ctx, args.provisional, crate::common::repo::Facet::Resolve)?;
    let state = pkg_state::open_readonly(&ctx.state_root)
        .map_err(|e| Error::State(e.to_string()))?;
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    // Scoped the way upgrade scopes: name or name/subpkg, installed only.
    let mut targets: BTreeSet<PackageId> = BTreeSet::new();
    for arg in &args.names {
        targets.extend(expand_installed(&installed, arg).map_err(|e| {
            Error::Resolve(format!("{e}; stage-update only stages upgrades of installed packages"))
        })?);
    }
    let mut goals = Vec::new();
    for id in &installed {
        if !targets.is_empty() && !targets.contains(id) {
            continue;
        }
        if let Some(pinned) = chain.pinned(id) {
            goals.push(Goal::Converge(Selected::from_manifest(pinned)));
        }
    }
    if args.names.is_empty() {
        goals.extend(
            crate::common::roots::wanted_missing(
                state.roots(),
                &chain,
                &installed,
                &ctx.include_subpkgs,
            )
            .goals,
        );
    }
    let repo_idx = chain.shadowed_index();
    // Staging must not read the staged cache, or a blob already present would
    // look like it needs no fetch for the wrong reason.
    let store = payload_store_uncached(ctx)?;
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?;
    let engine = pkg_install::open_with_manifests(&ctx.state_root, &repo_idx, &*store, &manifests)
        .map_err(|e| Error::Install(e.to_string()))?;
    verbose::timed("resolve + plan", || {
        engine.plan(&goals).map_err(|e| Error::Install(e.to_string()))
    })
}

pub(crate) fn staged_path(dir: &std::path::Path, sha256: &str) -> Option<std::path::PathBuf> {
    repo_layout::data_path(dir, sha256).ok()
}

/// Whether a payload is already on disk, and so read from there rather than
/// fetched.
pub(crate) fn is_staged(dir: &std::path::Path, sha256: &str) -> bool {
    staged_path(dir, sha256).is_some_and(|p| p.is_file())
}

/// Register with the progress line only the fetches that will cross the
/// network. A staged blob is read off disk without a meter, so counting it
/// leaves the counter stuck short of its total at the end of the transfer.
pub(crate) fn expect_unstaged(ctx: &Ctx, fetches: &[pkg_install::FetchSpec]) {
    if !progress::enabled() {
        return;
    }
    let dir = cache::blobs_dir(&ctx.state_root);
    progress::expect_fetches(
        &fetches
            .iter()
            .filter(|f| !is_staged(&dir, &f.data_sha256))
            .cloned()
            .collect::<Vec<_>>(),
    );
}

/// Whether a staged blob can be trusted to stand in for a fetch.
///
/// Presence alone is not enough. A staged file that is damaged -- truncated by
/// a full disk, corrupted on the media, edited by hand -- would otherwise be
/// counted as done, `stage-update` would report success, and the failure would
/// surface much later as a digest mismatch during an upgrade's extraction.
/// That is the worst place to find out, because the whole point of staging was
/// to make that step reliable.
///
/// The size check is free and catches truncation, which is the realistic
/// damage. `--verify` re-hashes instead, which is the only way to catch a
/// same-size corruption but costs a full read of everything staged. A manifest
/// declaring no size (0) leaves nothing cheap to compare, so presence is all
/// there is unless `--verify` is on.
fn staged_ok(dir: &std::path::Path, sha256: &str, size: u64, verify: bool) -> bool {
    let Some(path) = staged_path(dir, sha256) else {
        return false;
    };
    let Ok(md) = std::fs::metadata(&path) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    if size > 0 && md.len() != size {
        verbose::log(
            2,
            format!(
                "restaging {}: staged {} bytes, manifest declares {size}",
                &sha256[..12.min(sha256.len())],
                md.len()
            ),
        );
        return false;
    }
    if !verify {
        return true;
    }
    match file_sha256(&path) {
        Some(actual) if actual == sha256 => true,
        _ => {
            verbose::log(
                2,
                format!("restaging {}: digest mismatch", &sha256[..12.min(sha256.len())]),
            );
            false
        }
    }
}

fn file_sha256(path: &std::path::Path) -> Option<String> {
    use sha2::Digest;
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Fetch one blob into the cache, hashing it on the way in and publishing it
/// only once it is complete and correct.
///
/// A download is never written at its final path. It streams into a temp file
/// beside it and is moved into place by a single `rename(2)`, so the
/// content-addressed path only ever names a whole, digest-checked payload --
/// there is no window in which a reader could open a half-written blob, and an
/// interrupted or failed download leaves the destination untouched. Same
/// filesystem by construction (the temp sits in the destination's own
/// directory), which is what makes the rename atomic rather than a copy.
///
/// The digest check happens inside that write, so a mismatch lands nothing at
/// all: the cache never holds bytes that were known wrong on arrival. That is
/// what lets a later run treat a present blob as a valid one. Belt and braces
/// against a remote, where `pkg_fetch_blob`'s reader already verifies at EOF --
/// but the only check at all when staging from a local repo directory, which
/// does no verification of its own.
///
/// A hard kill can still strand the temp file itself (`O_TMPFILE` would avoid
/// even that, at the cost of a syscall dependency here). It is inert: it does
/// not sit at any blob's path, so nothing will ever read it or mistake it for
/// a staged payload, and `--prune` removes it once it is an hour old.
/// How many blobs are pulled at once.
///
/// One at a time leaves the link idle between requests and, worse, lets a
/// single large payload block every small one behind it: a measured upgrade
/// spent 104 of its 175 download seconds on one blob while 17 others waited.
/// The uplink also gives more in aggregate than any one flow -- the mirror
/// pushes over 16 streams for exactly that reason (repo-server STATUS).
///
/// Four rather than sixteen because this is a client, not a bulk push: it is
/// enough to keep the pipe busy and to stop one big blob serializing the rest,
/// without a single `pkg upgrade` opening a burst of connections at a repo
/// that is serving everyone else too.
pub(crate) const FETCH_STREAMS: usize = 4;

/// Stage every missing blob, [`FETCH_STREAMS`] at a time.
///
/// Work-stealing off one counter rather than a fixed split: payload sizes
/// differ by orders of magnitude, so a static chunking leaves whichever worker
/// drew the kernel running alone at the end -- the exact serialization this
/// exists to remove.
///
/// The first error wins and the rest are dropped. Each blob is verified and
/// atomically written by [`stage_one`], so a failed run leaves the ones that
/// finished staged and nothing half-written.
pub(crate) fn stage_all(
    store: &(dyn PayloadStore + Sync),
    dir: &std::path::Path,
    missing: &[(String, u64)],
) -> Result<(usize, u64), Error> {
    let n = missing.len();
    if n <= 1 {
        let mut bytes = 0u64;
        for (sha, _) in missing {
            bytes += stage_one(store, dir, sha)?;
        }
        return Ok((n, bytes));
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = FETCH_STREAMS.min(n);
    let results: Vec<Result<u64, Error>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut mine: Vec<Result<u64, Error>> = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n {
                            return mine;
                        }
                        mine.push(stage_one(store, dir, &missing[i].0));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("stage worker panicked"))
            .collect()
    });
    let mut bytes = 0u64;
    for r in results {
        bytes += r?;
    }
    Ok((n, bytes))
}

pub(crate) fn stage_one(
    store: &(dyn PayloadStore + Sync),
    dir: &std::path::Path,
    sha256: &str,
) -> Result<u64, Error> {
    let path = staged_path(dir, sha256).ok_or_else(|| {
        Error::InvalidArg(format!("not a valid payload digest: {sha256}"))
    })?;
    let mut reader = store.open(sha256).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    let mut written = 0u64;
    repo_layout::atomic_write_streamed(&path, |f| {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            std::io::Write::write_all(f, &buf[..n])?;
            written += n as u64;
        }
        let actual = hex::encode(hasher.finalize());
        if actual != sha256 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("payload digest mismatch: expected {sha256}, got {actual}"),
            ));
        }
        Ok(())
    })
    .map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    verbose::log(3, format!("staged {} ({written} bytes)", &sha256[..12.min(sha256.len())]));
    Ok(written)
}

/// Drop staged blobs the current plan does not name. Returns (count, bytes).
fn prune(
    dir: &std::path::Path,
    keep: &BTreeSet<&str>,
    dry_run: bool,
) -> Result<(usize, u64), Error> {
    let data = dir.join("data");
    if !data.is_dir() {
        return Ok((0, 0));
    }
    let mut dropped = 0usize;
    let mut freed = 0u64;
    let now = std::time::SystemTime::now();
    // Canonical layout is data/<2>/<2>/<sha>; walk exactly that depth rather
    // than recursing blindly over whatever else may be under the cache.
    for a in read_dir(&data)? {
        for b in read_dir(&a)? {
            for blob in read_dir(&b)? {
                let Some(name) = blob.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                // A download interrupted mid-stream leaves <sha>.tmp.<pid>.
                let stale_tmp = cache::is_stale_tmp(&blob, now);
                let is_blob = name.len() == 64 && name.bytes().all(|c| c.is_ascii_hexdigit());
                if !stale_tmp && (!is_blob || keep.contains(name)) {
                    continue;
                }
                let size = std::fs::metadata(&blob).map(|m| m.len()).unwrap_or(0);
                if dry_run || std::fs::remove_file(&blob).is_ok() {
                    dropped += 1;
                    freed += size;
                }
            }
        }
    }
    Ok((dropped, freed))
}

fn read_dir(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>, Error> {
    match std::fs::read_dir(dir) {
        Ok(rd) => Ok(rd.flatten().map(|e| e.path()).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Error::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

fn report_plan(ctx: &Ctx, count: usize, total: usize, bytes: u64, dry_run: bool) {
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "dry_run": dry_run,
                "blobs_total": total,
                "blobs": count,
                "bytes": bytes,
            })
        );
        return;
    }
    if count == 0 {
        println!("nothing to stage ({total} package(s) already present)");
        return;
    }
    let verb = if dry_run { "would stage" } else { "staged" };
    println!("{verb} {count} of {total} package(s), {}", units::bytes(bytes));
}

fn report_prune(ctx: &Ctx, dropped: usize, freed: u64, dry_run: bool) {
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "dry_run": dry_run,
                "pruned": dropped,
                "bytes_freed": freed,
            })
        );
        return;
    }
    if dropped == 0 {
        println!("nothing to prune");
        return;
    }
    let (verb, freed_verb) = if dry_run { ("would prune", "would free") } else { ("pruned", "freed") };
    println!("{verb} {dropped} staged package(s), {freed_verb} {}", units::bytes(freed));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_blob(dir: &std::path::Path, sha: &str, bytes: &[u8]) {
        let p = repo_layout::data_path(dir, sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    #[test]
    fn prune_keeps_wanted_and_drops_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let keep_sha = "aa".repeat(32);
        let drop_sha = "bb".repeat(32);
        write_blob(tmp.path(), &keep_sha, b"keep me");
        write_blob(tmp.path(), &drop_sha, b"drop me!!");

        let keep: BTreeSet<&str> = [keep_sha.as_str()].into_iter().collect();
        let (dropped, freed) = prune(tmp.path(), &keep, false).unwrap();
        assert_eq!(dropped, 1);
        assert_eq!(freed, 9);
        assert!(repo_layout::data_path(tmp.path(), &keep_sha).unwrap().is_file());
        assert!(!repo_layout::data_path(tmp.path(), &drop_sha).unwrap().is_file());
    }

    fn aged(path: &std::path::Path, secs: u64) {
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
        std::fs::File::options().write(true).open(path).unwrap().set_modified(when).unwrap();
    }

    #[test]
    fn prune_sweeps_an_interrupted_download_once_it_is_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let sha = "dd".repeat(32);
        write_blob(tmp.path(), &sha, b"kept");
        let dir = repo_layout::data_path(tmp.path(), &sha).unwrap().parent().unwrap().to_path_buf();
        let (old, fresh) = (dir.join(format!("{sha}.tmp.4242")), dir.join(format!("{sha}.tmp.4343")));
        std::fs::write(&old, b"partial").unwrap();
        std::fs::write(&fresh, b"in flight").unwrap();
        aged(&old, 7200);
        let keep: BTreeSet<&str> = [sha.as_str()].into_iter().collect();
        assert_eq!(prune(tmp.path(), &keep, false).unwrap(), (1, 7));
        assert!(!old.exists() && fresh.exists());
    }

    #[test]
    fn prune_on_an_empty_cache_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(prune(tmp.path(), &BTreeSet::new(), false).unwrap(), (0, 0));
    }

    // Anything that is not a 64-hex blob name is left alone, so a stray file
    // under the cache is never swept up by a prune.
    #[test]
    fn prune_ignores_non_blob_files() {
        let tmp = tempfile::tempdir().unwrap();
        let sha = "cc".repeat(32);
        write_blob(tmp.path(), &sha, b"blob");
        let stray = repo_layout::data_path(tmp.path(), &sha).unwrap();
        let stray = stray.parent().unwrap().join("README");
        std::fs::write(&stray, b"not a blob").unwrap();
        prune(tmp.path(), &BTreeSet::new(), false).unwrap();
        assert!(stray.is_file(), "a non-blob file must survive a prune");
    }

}
