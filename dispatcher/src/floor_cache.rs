//! Per-round build-floor cache.
//!
//! The wholesale buildroot ("floor") -- every package in the prior
//! stage repo, installed into a build sysroot -- is byte-identical for
//! every job built against the same buildroot in a round. Re-extracting
//! it from package payloads per job is `O(jobs x floor)`: a ~60k-file
//! self-hosted floor costs minutes of zstd-decode + sha256 + small-file
//! writes on every leaf build. stage0 hides this only because it is
//! tiny.
//!
//! This module extracts the floor exactly once per distinct buildroot
//! content (keyed on the repo's `pkgs/` state) into a read-only template
//! tree, then materializes each job's sysroot as a cheap reflink clone
//! of that template (`cp --reflink=auto`, CoW on XFS/btrfs, plain copy
//! elsewhere). The expensive extraction is paid once per round; each job
//! pays only the clone plus its own small cross-recipe overlay.
//!
//! The reflink clone is the portable backend. The asymptotic fix -- a
//! virtual buildroot mounted as an overlayfs lower inside the sandbox's
//! user namespace, `O(1)` per job -- reuses this same cached template as
//! its lowerdir; only the per-job materialization step differs.

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Error;

/// Bumped when the floor's on-disk shape or the set of packages it holds
/// changes for reasons not visible in the buildroot's `pkgs/` content
/// (e.g. a change to which subpackages count as build-relevant). Folded
/// into the cache key so such a change invalidates every prior template.
const FORMAT_VERSION: &str = "floor-v5";

/// A materialization-ready floor: a read-only template tree plus the
/// metadata `assemble_sysroot_if_needed` needs to finish the sysroot.
pub struct Floor {
    /// Read-only template directory; clone its contents into a job
    /// sysroot via [`clone_tree`].
    pub tree: PathBuf,
    /// Deferred directory chmods from the wholesale pass, as paths
    /// RELATIVE to `tree`. The caller rejoins them onto the per-job
    /// sysroot and applies them after its own overlay pass, preserving
    /// the cross-pass chmod deferral (restrictive modes like
    /// `/usr/include` 0555 must not be applied until the overlay has
    /// written into those dirs).
    pub pending: Vec<(PathBuf, u32)>,
    /// Packages installed into the floor, for the assembled-sysroot
    /// listing and the directory-ownership closure manifests.
    pub installed: Vec<pkg_sysroot::InstalledPackage>,
    /// Bytes extracted when the floor was first built.
    pub bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct FloorPkg {
    name: String,
    subpkg: String,
    version: String,
    release: u32,
    arch: String,
    file_count: usize,
    payload_sha256: String,
    manifest_sha256: String,
    origin: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct FloorMeta {
    bytes: u64,
    pending: Vec<(PathBuf, u32)>,
    installed: Vec<FloorPkg>,
}

/// Build the floor for `chain`/`install` once and reuse it thereafter.
/// `chain` is the buildroot repo followed by every repo it transitively
/// floors on, nearest-first, so an upper layer's rebuild of a name
/// shadows the lower layer's. Concurrent cold builders are serialized by
/// a per-key advisory lock so a round's first wave extracts the floor
/// once, not once per job. `prepare` runs only when the floor has to be
/// extracted, under the lock, before anything reads a payload.
pub fn ensure_floor(
    cache_root: &Path,
    chain: &[&Path],
    install: &[String],
    prepare: &dyn Fn() -> Result<(), Error>,
) -> Result<Floor, Error> {
    let key = content_key(chain, install)?;
    let floor_root = cache_root.join("floor");
    mkdir_p(&floor_root)?;

    let entry = floor_root.join(&key);
    let tree = entry.join("tree");
    let meta_path = entry.join("meta.json");

    // Fast path: a prior job already published this floor.
    if meta_path.is_file() && tree.is_dir() {
        mark_used(&entry);
        return load_floor(tree, &meta_path);
    }

    // Cold path: serialize so a round's first wave doesn't all extract
    // the same 60k-file floor in parallel. flock is advisory and
    // released on close/exit, so a crashed builder can't wedge the key.
    let lock = File::create(floor_root.join(format!("{key}.lock")))
        .map_err(|e| publish(format!("floor lock create: {e}")))?;
    flock_exclusive(&lock)?;

    // Built while we waited on the lock?
    if meta_path.is_file() && tree.is_dir() {
        mark_used(&entry);
        return load_floor(tree, &meta_path);
    }

    // An on-demand federated floor holds only manifests until a build needs
    // the payloads; a cached template needs none, so fetch only here.
    prepare()?;

    let tmp = floor_root.join(format!(".build-{key}.{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let tmp_tree = tmp.join("tree");
    mkdir_p(&tmp_tree)?;

    // The floor is one coherent prior-stage buildroot stack; no named-pointer
    // pins apply (cross-recipe deps get pinned in the overlay passes).
    let no_pins = std::collections::BTreeMap::new();
    let (summary, pending_abs) = pkg_sysroot::assemble_deferred_dir_chmod(&pkg_sysroot::AssembleRequest {
        stage_repos: chain,
        install,
        context: pkg_sysroot::Context::Host,
        sysroot: &tmp_tree,
        pins: &no_pins,
        soft_pins: false,
    })
    .map_err(|e| publish(format!("floor assembly failed: {e}")))?;

    let pending: Vec<(PathBuf, u32)> = pending_abs
        .iter()
        .filter_map(|(p, m)| p.strip_prefix(&tmp_tree).ok().map(|r| (r.to_path_buf(), *m)))
        .collect();

    let meta = FloorMeta {
        bytes: summary.bytes_extracted,
        pending: pending.clone(),
        installed: summary.installed.iter().map(to_floorpkg).collect(),
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| publish(format!("floor meta encode: {e}")))?;
    fs::write(tmp.join("meta.json"), &meta_bytes)
        .map_err(|e| publish(format!("floor meta write: {e}")))?;

    // Atomic publish: rename the fully-built tmp dir onto the final key.
    // Under the lock nothing else publishes this key; the EEXIST branch
    // only guards a pre-lock winner the re-check somehow missed.
    match fs::rename(&tmp, &entry) {
        Ok(()) => {}
        Err(_) if meta_path.is_file() => {
            let _ = fs::remove_dir_all(&tmp);
            drop(lock);
            return load_floor(tree, &meta_path);
        }
        Err(e) => return Err(publish(format!("floor publish rename: {e}"))),
    }
    prune_stale(&floor_root, &key, retention_secs());
    drop(lock);

    Ok(Floor {
        tree,
        pending,
        installed: summary.installed,
        bytes: summary.bytes_extracted,
    })
}

/// Reflink-clone a floor template's contents into `dest`. Uses
/// `cp --reflink=auto`, which CoW-clones on reflink-capable filesystems
/// (XFS with `reflink=1`, btrfs) and falls back to a byte copy
/// elsewhere; `-dR --preserve=mode,timestamps,links` keeps the floor's
/// modes, mtimes, symlinks, and intra-tree hardlinks intact. Override
/// the binary via `UR_FLOOR_CP`.
///
/// The floor carries 0000 files (`/etc/shadow`, `/etc/gshadow` from the
/// seed's filesystem package); an unprivileged owner cannot open a 0000
/// file even to read it, and cp must read every source. Run under a user
/// namespace that maps the build user to root (`unshare
/// --map-root-user`, CAP_DAC_OVERRIDE) so the reads succeed -- the same
/// primitive [`run_sysusers`](crate::worker_pipeline) relies on.
/// `--preserve=mode` keeps the 0000 bits in the clone.
pub fn clone_tree(tree: &Path, dest: &Path) -> Result<(), Error> {
    let cp = std::env::var("UR_FLOOR_CP").unwrap_or_else(|_| "cp".to_string());
    clone_tree_with(&cp, tree, dest)
}

fn clone_tree_with(cp: &str, tree: &Path, dest: &Path) -> Result<(), Error> {
    mkdir_p(dest)?;
    let out = std::process::Command::new("unshare")
        .arg("--map-root-user")
        .arg(cp)
        .arg("-dR")
        .arg("--preserve=mode,timestamps,links")
        .arg("--reflink=auto")
        .arg(format!("{}/.", tree.display()))
        .arg(dest)
        .output()
        .map_err(|e| {
            publish(format!(
                "running unshare --map-root-user {cp}: {e} \
                 (build host must provide util-linux unshare)"
            ))
        })?;
    if !out.status.success() {
        return Err(publish(format!(
            "unshare --map-root-user {cp} floor clone {} -> {} failed ({}): {}",
            tree.display(),
            dest.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn load_floor(tree: PathBuf, meta_path: &Path) -> Result<Floor, Error> {
    let bytes = fs::read(meta_path).map_err(|e| publish(format!("floor meta read: {e}")))?;
    let meta: FloorMeta =
        serde_json::from_slice(&bytes).map_err(|e| publish(format!("floor meta parse: {e}")))?;
    let installed = meta.installed.iter().map(from_floorpkg).collect();
    Ok(Floor {
        tree,
        pending: meta.pending,
        installed,
        bytes: meta.bytes,
    })
}

/// Digest the floor chain's installable content. Any package add,
/// rebuild, or release bump rewrites a `pkg-meta` (new path or new
/// mtime/size), so its `(relpath, len, mtime)` triple shifts the key and
/// invalidates the floor. Walking metadata is cheap next to the
/// extraction it guards.
///
/// Each chain member is folded in at its own position: shadowing is
/// order-dependent, so two chains over the same repos in a different
/// order must not share a template.
fn content_key(chain: &[&Path], install: &[String]) -> Result<String, Error> {
    let mut hasher = Sha256::new();
    hasher.update(FORMAT_VERSION.as_bytes());
    hasher.update([0xff]);

    let mut specs: Vec<&str> = install.iter().map(String::as_str).collect();
    specs.sort_unstable();
    for s in &specs {
        hasher.update(s.as_bytes());
        hasher.update([0]);
    }
    hasher.update([0xff]);

    for (idx, root) in chain.iter().enumerate() {
        hasher.update((idx as u32).to_le_bytes());
        let mut metas: Vec<(String, u64, i64, i64)> = Vec::new();
        collect_pkg_metas(&root.join("pkgs"), &mut metas)?;
        metas.sort_unstable();
        for (rel, len, mtime, mtime_ns) in &metas {
            hasher.update(rel.as_bytes());
            hasher.update(len.to_le_bytes());
            hasher.update(mtime.to_le_bytes());
            hasher.update(mtime_ns.to_le_bytes());
            hasher.update([0]);
        }
        hasher.update([0xfe]);
    }

    Ok(hex::encode(&hasher.finalize()[..8]))
}

fn collect_pkg_metas(base: &Path, out: &mut Vec<(String, u64, i64, i64)>) -> Result<(), Error> {
    if !base.exists() {
        return Ok(()); // absent pkgs/ -> empty key contribution
    }
    for path in repo_layout::pkg_meta_paths(base) {
        let path = path.map_err(|e| publish(format!("read under {}: {e}", base.display())))?;
        let md =
            fs::metadata(&path).map_err(|e| publish(format!("stat {}: {e}", path.display())))?;
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        out.push((rel, md.len(), md.mtime(), md.mtime_nsec()));
    }
    Ok(())
}

/// Bump the template dir's mtime so [`prune_stale`] ages it by last use,
/// not by build time.
fn mark_used(entry: &Path) {
    if let Ok(f) = File::open(entry) {
        let _ = f.set_modified(std::time::SystemTime::now());
    }
}

/// Retention window (seconds) for stale floor templates. Override via
/// `UR_FLOOR_RETENTION_S`; defaults to 12h, far longer than any
/// clone, so a template handed out since the last window is never a reap
/// candidate.
fn retention_secs() -> u64 {
    retention_from(std::env::var("UR_FLOOR_RETENTION_S").ok().as_deref())
}

fn retention_from(value: Option<&str>) -> u64 {
    value.and_then(|v| v.parse::<u64>().ok()).unwrap_or(12 * 3600)
}

/// Best-effort removal of floor templates other than `keep` not handed
/// out for `retention` seconds. Every hand-out bumps the dir mtime and a
/// clone finishes in minutes, far inside the window, so an in-use
/// template is never reaped.
fn prune_stale(floor_root: &Path, keep: &str, retention: u64) {
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => return,
    };
    let Ok(entries) = fs::read_dir(floor_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == keep || name.starts_with(".build-") || name.ends_with(".lock") {
            continue;
        }
        let Ok(md) = entry.metadata() else { continue };
        if !md.is_dir() {
            continue;
        }
        let age_ok = md
            .modified()
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| now.saturating_sub(d.as_secs()) > retention)
            .unwrap_or(false);
        if age_ok {
            let _ = fs::remove_dir_all(entry.path());
            let _ = fs::remove_file(floor_root.join(format!("{name}.lock")));
        }
    }
}

fn to_floorpkg(p: &pkg_sysroot::InstalledPackage) -> FloorPkg {
    FloorPkg {
        name: p.name.clone(),
        subpkg: p.subpkg.clone(),
        version: p.version.clone(),
        release: p.release,
        arch: p.arch.clone(),
        file_count: p.file_count,
        payload_sha256: p.payload_sha256.clone(),
        manifest_sha256: p.manifest_sha256.clone(),
        origin: p.origin.clone(),
    }
}

fn from_floorpkg(p: &FloorPkg) -> pkg_sysroot::InstalledPackage {
    pkg_sysroot::InstalledPackage {
        name: p.name.clone(),
        subpkg: p.subpkg.clone(),
        version: p.version.clone(),
        release: p.release,
        arch: p.arch.clone(),
        file_count: p.file_count,
        payload_sha256: p.payload_sha256.clone(),
        manifest_sha256: p.manifest_sha256.clone(),
        origin: p.origin.clone(),
    }
}

fn flock_exclusive(f: &File) -> Result<(), Error> {
    rustix::fs::flock(f, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| publish(format!("floor lock: {e}")))
}

fn mkdir_p(p: &Path) -> Result<(), Error> {
    fs::create_dir_all(p).map_err(|e| publish(format!("mkdir {}: {e}", p.display())))
}

fn publish(message: String) -> Error {
    Error::Publish { message }
}

/// Open a lib-only floor's `/usr/lib64` for extraction. When the cloned
/// floor carries `/usr/lib64` as a SYMLINK into `lib` (any native, lib-only
/// stage repo's `filesystem`), replace it with an empty real directory so
/// the cross-recipe / host / probe extraction passes can write
/// `/usr/lib64/*` content -- e.g. an old, still-lib64-split dependency
/// pulled from the overlay -- without pkg-payload refusing to traverse the
/// symlink. [`usrmerge_lib64`], run after all passes, re-collapses the
/// directory back into `/usr/lib` + a `lib` symlink, so the sandbox sees
/// the canonical single-libdir layout. This makes a lib-only floor behave
/// like the Fedora-seed floor (real `/usr/lib64` dir) during extraction.
/// No-op when `/usr/lib64` is absent or already a real directory.
///
/// Removing the symlink loses nothing: a lib-only floor's actual library
/// content lives in the real `/usr/lib` (writes through the symlink landed
/// there); the emptied `/usr/lib64` only receives this job's overlay
/// extractions, which `usrmerge_lib64` then folds back into `/usr/lib`.
pub fn desymlink_lib64(tree: &Path) -> Result<(), Error> {
    let lib64 = tree.join("usr/lib64");
    match fs::symlink_metadata(&lib64) {
        Ok(m) if m.file_type().is_symlink() => {
            fs::remove_file(&lib64)
                .map_err(|e| publish(format!("desymlink rm {}: {e}", lib64.display())))?;
            fs::create_dir(&lib64)
                .map_err(|e| publish(format!("desymlink mkdir {}: {e}", lib64.display())))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Collapse a lib64 build sysroot into single-libdir. When the assembled
/// sysroot carries `/usr/lib64` as a real directory (the Fedora-derived
/// stage0 seed, OR a lib-only floor reopened by [`desymlink_lib64`]),
/// merge its tree into `/usr/lib` and replace `/usr/lib64`
/// with a `lib` symlink. `detect_libdir` then reads the sysroot as
/// lib-only and every probe threads `--libdir=/usr/lib`; the seed's
/// lib64-configured gcc still resolves its libraries through the
/// compatibility symlink. Run after BOTH assembly passes (the wholesale
/// floor and the cross-recipe overlay), so neither extraction has to
/// write through the symlink -- pkg-sysroot refuses that. Idempotent: a
/// sysroot whose `/usr/lib64` is already a symlink (any lib-only stage
/// output) is left untouched, so a self-hosting chain's later stages pass
/// through unchanged.
pub fn usrmerge_lib64(tree: &Path) -> Result<(), Error> {
    let usr = tree.join("usr");
    let lib = usr.join("lib");
    let lib64 = usr.join("lib64");
    let md = match fs::symlink_metadata(&lib64) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return Ok(());
    }
    mkdir_p(&lib)?;
    merge_dir(&lib64, &lib)?;
    fs::remove_dir_all(&lib64).map_err(|e| publish(format!("usrmerge rm {}: {e}", lib64.display())))?;
    std::os::unix::fs::symlink("lib", &lib64)
        .map_err(|e| publish(format!("usrmerge symlink {}: {e}", lib64.display())))
}

/// Recursively move every entry of `src` (lib64) into `dst` (lib),
/// merging directories present on both sides and moving everything else
/// by rename (same filesystem, so atomic and cheap). When lib and lib64
/// both hold a non-directory at the same path, the lib copy wins and the
/// lib64 duplicate is dropped: the assembled sysroot layers the pass-2
/// overlay (in /usr/lib) over the seed floor (in /usr/lib64), so a
/// collision is an overlaid dep that has gone lib-only ahead of the seed
/// -- the overlay is the one the recipe asked for. A directory-vs-file
/// disagreement is a genuine error.
fn merge_dir(src: &Path, dst: &Path) -> Result<(), Error> {
    let entries = fs::read_dir(src).map_err(|e| publish(format!("usrmerge read {}: {e}", src.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| publish(format!("usrmerge entry: {e}")))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let from_is_dir = entry
            .file_type()
            .map_err(|e| publish(format!("usrmerge stat {}: {e}", from.display())))?
            .is_dir();
        match fs::symlink_metadata(&to) {
            Err(_) => fs::rename(&from, &to)
                .map_err(|e| publish(format!("usrmerge mv {} -> {}: {e}", from.display(), to.display())))?,
            Ok(dm) if from_is_dir && dm.is_dir() => merge_dir(&from, &to)?,
            Ok(dm) if !from_is_dir && !dm.is_dir() => {
                eprintln!(
                    "usrmerge: lib and lib64 both provide {}; keeping lib (overlay), dropping lib64",
                    to.display()
                );
                fs::remove_file(&from)
                    .map_err(|e| publish(format!("usrmerge drop lib64 dup {}: {e}", from.display())))?;
            }
            Ok(_) => {
                return Err(publish(format!(
                    "usrmerge dir/non-dir mismatch at {}: lib and lib64 disagree on type",
                    to.display()
                )))
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn write(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn seed_pkg_meta(buildroot: &Path, rel: &str, bytes: &[u8]) {
        write(&buildroot.join("pkgs").join(rel).join("pkg-meta"), bytes);
    }

    #[test]
    fn usrmerge_collapses_real_lib64_into_lib_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        write(&tree.join("usr/lib/python3/foo.py"), b"x");
        write(&tree.join("usr/lib/games/keep"), b"g1");
        write(&tree.join("usr/lib64/libc.so.6"), b"c");
        write(&tree.join("usr/lib64/games/also"), b"g2");
        symlink("libc.so.6", tree.join("usr/lib64/libc.so")).unwrap();

        usrmerge_lib64(tree).unwrap();

        let l64 = fs::symlink_metadata(tree.join("usr/lib64")).unwrap();
        assert!(l64.file_type().is_symlink(), "lib64 is now a symlink");
        assert_eq!(fs::read_link(tree.join("usr/lib64")).unwrap(), Path::new("lib"));
        assert!(tree.join("usr/lib/libc.so.6").is_file(), "lib64 file moved into lib");
        assert!(fs::symlink_metadata(tree.join("usr/lib/libc.so")).unwrap().file_type().is_symlink());
        assert!(tree.join("usr/lib/python3/foo.py").is_file(), "pre-existing lib kept");
        assert!(tree.join("usr/lib/games/keep").is_file(), "shared dir merged (lib side)");
        assert!(tree.join("usr/lib/games/also").is_file(), "shared dir merged (lib64 side)");
    }

    #[test]
    fn usrmerge_file_collision_keeps_lib_drops_lib64() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        // same path in both: lib = overlay (wins), lib64 = seed (dropped)
        write(&tree.join("usr/lib/libLTO.so"), b"overlay-lib-only");
        write(&tree.join("usr/lib64/libLTO.so"), b"seed-lib64");
        // a lib64-only file still moves over
        write(&tree.join("usr/lib64/libc.so.6"), b"c");

        usrmerge_lib64(tree).unwrap();

        assert!(fs::symlink_metadata(tree.join("usr/lib64")).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(tree.join("usr/lib/libLTO.so")).unwrap(), b"overlay-lib-only", "lib copy wins");
        assert!(tree.join("usr/lib/libc.so.6").is_file(), "lib64-only file still merged");
    }

    #[test]
    fn usrmerge_is_idempotent_on_symlinked_lib64() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        write(&tree.join("usr/lib/libc.so.6"), b"c");
        symlink("lib", tree.join("usr/lib64")).unwrap();
        usrmerge_lib64(tree).unwrap();
        assert!(
            fs::symlink_metadata(tree.join("usr/lib64")).unwrap().file_type().is_symlink(),
            "already-symlinked lib64 left untouched"
        );
    }

    #[test]
    fn desymlink_lib64_reopens_then_usrmerge_recollapses() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        // lib-only floor: real content in /usr/lib, /usr/lib64 -> lib.
        write(&tree.join("usr/lib/libc.so.6"), b"c");
        symlink("lib", tree.join("usr/lib64")).unwrap();

        desymlink_lib64(tree).unwrap();
        let md = fs::symlink_metadata(tree.join("usr/lib64")).unwrap();
        assert!(md.is_dir() && !md.file_type().is_symlink(), "lib64 reopened as a real dir");
        assert!(tree.join("usr/lib/libc.so.6").is_file(), "lib content preserved");

        // An extraction pass writes a still-lib64-split dep into the reopened
        // dir; usrmerge then folds it back into the canonical layout.
        write(&tree.join("usr/lib64/libelf.so"), b"e");
        usrmerge_lib64(tree).unwrap();
        assert!(
            fs::symlink_metadata(tree.join("usr/lib64")).unwrap().file_type().is_symlink(),
            "re-collapsed to /usr/lib64 -> lib"
        );
        assert!(tree.join("usr/lib/libelf.so").is_file(), "extracted lib64 content folded into lib");
        assert!(tree.join("usr/lib/libc.so.6").is_file(), "original lib content kept");
    }

    #[test]
    fn desymlink_lib64_noop_on_absent_or_real_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path();
        desymlink_lib64(tree).unwrap(); // absent -> ok
        fs::create_dir_all(tree.join("usr/lib64")).unwrap();
        write(&tree.join("usr/lib64/keep"), b"x");
        desymlink_lib64(tree).unwrap(); // real dir -> untouched
        assert!(tree.join("usr/lib64/keep").is_file(), "real lib64 dir left as-is");
    }

    #[test]
    fn content_key_is_stable_and_content_sensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed_pkg_meta(root, "make/bin/4.4/1/x86_64", b"a");
        seed_pkg_meta(root, "gcc/bin/14/1/x86_64", b"bb");
        let install = vec!["make/bin".to_string(), "gcc/bin".to_string()];

        let k1 = content_key(&[root], &install).unwrap();
        let k2 = content_key(&[root], &install).unwrap();
        assert_eq!(k1, k2, "same content -> same key");

        // A different install subset is a different floor.
        let k_sub = content_key(&[root], &["make/bin".to_string()]).unwrap();
        assert_ne!(k1, k_sub);

        // A rebuilt package (changed pkg-meta) invalidates the key.
        seed_pkg_meta(root, "gcc/bin/14/1/x86_64", b"ccc-changed");
        let k3 = content_key(&[root], &install).unwrap();
        assert_ne!(k1, k3, "changed pkg-meta -> new key");

        // A new package likewise invalidates.
        seed_pkg_meta(root, "sed/bin/4.9/1/x86_64", b"d");
        let k4 = content_key(&[root], &install).unwrap();
        assert_ne!(k3, k4, "added package -> new key");
    }

    #[test]
    fn content_key_empty_pkgs_is_handled() {
        let tmp = tempfile::tempdir().unwrap();
        // No pkgs/ dir at all -- key still computable (empty contribution).
        let k = content_key(&[tmp.path()], &[]).unwrap();
        assert_eq!(k.len(), 16);
    }

    #[test]
    fn content_key_spans_the_whole_chain_and_is_order_sensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("Common");
        let lower = tmp.path().join("Base");
        seed_pkg_meta(&upper, "cairo/lib/1.18/1/x86_64", b"a");
        seed_pkg_meta(&lower, "glibc/lib/2.42/1/x86_64", b"b");
        let install = vec!["glibc/lib".to_string()];

        let solo = content_key(&[&upper], &install).unwrap();
        let chained = content_key(&[&upper, &lower], &install).unwrap();
        assert_ne!(solo, chained, "a lower chain member contributes to the key");

        // Shadowing is order-dependent, so the reversed chain is a
        // different floor even over the same repos.
        let reversed = content_key(&[&lower, &upper], &install).unwrap();
        assert_ne!(chained, reversed, "chain order shifts the key");

        // A rebuild anywhere in the chain still invalidates.
        seed_pkg_meta(&lower, "glibc/lib/2.42/2/x86_64", b"c");
        assert_ne!(
            chained,
            content_key(&[&upper, &lower], &install).unwrap(),
            "lower-member rebuild -> new key"
        );
    }

    #[test]
    fn clone_tree_preserves_files_modes_symlinks_and_hardlinks() {
        // Gated on the util-linux unshare wrapper, like run_sysusers:
        // clone_tree runs cp under `unshare --map-root-user`.
        if std::process::Command::new("unshare")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: unshare not on PATH");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(src.join("usr/include")).unwrap();
        let f = src.join("usr/include/crypt.h");
        fs::write(&f, b"header").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        // Hardlink within the tree.
        let hl = src.join("usr/include/crypt-link.h");
        fs::hard_link(&f, &hl).unwrap();
        // Symlink within the tree.
        symlink("crypt.h", src.join("usr/include/crypt-sym.h")).unwrap();

        let dest = tmp.path().join("sysroot");
        clone_tree(&src, &dest).unwrap();

        let df = dest.join("usr/include/crypt.h");
        assert_eq!(fs::read(&df).unwrap(), b"header");
        assert_eq!(
            fs::metadata(&df).unwrap().permissions().mode() & 0o777,
            0o640
        );
        // Hardlink identity survives the clone.
        let dhl = dest.join("usr/include/crypt-link.h");
        assert_eq!(fs::metadata(&df).unwrap().ino(), fs::metadata(&dhl).unwrap().ino());
        // Symlink copied as a symlink, not dereferenced.
        let dsym = dest.join("usr/include/crypt-sym.h");
        let md = fs::symlink_metadata(&dsym).unwrap();
        assert!(md.file_type().is_symlink());
        assert_eq!(fs::read_link(&dsym).unwrap(), Path::new("crypt.h"));
    }

    #[test]
    fn ensure_floor_fast_path_loads_without_rebuilding() {
        let tmp = tempfile::tempdir().unwrap();
        let buildroot = tmp.path().join("stage0");
        seed_pkg_meta(&buildroot, "make/bin/4.4/1/x86_64", b"a");
        let install = vec!["make/bin".to_string()];
        let cache = tmp.path().join("cache");

        // Pre-seed a cache entry at the computed key, bypassing assembly
        // (which would need real payloads). ensure_floor must hit the
        // fast path and return the seeded metadata verbatim.
        let key = content_key(&[&buildroot], &install).unwrap();
        let entry = cache.join("floor").join(&key);
        fs::create_dir_all(entry.join("tree/usr/lib")).unwrap();
        fs::write(entry.join("tree/usr/lib/marker"), b"x").unwrap();
        let meta = FloorMeta {
            bytes: 4242,
            pending: vec![(PathBuf::from("usr/include"), 0o555)],
            installed: vec![FloorPkg {
                name: "make".into(),
                subpkg: "bin".into(),
                version: "4.4".into(),
                release: 1,
                arch: "x86_64".into(),
                file_count: 7,
                payload_sha256: "00".repeat(32),
                manifest_sha256: "11".repeat(32),
                origin: buildroot.clone(),
            }],
        };
        fs::write(
            entry.join("meta.json"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let epoch = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec { tv_sec: 1, tv_nsec: 0 },
            last_modification: rustix::fs::Timespec { tv_sec: 1, tv_nsec: 0 },
        };
        rustix::fs::utimensat(rustix::fs::CWD, &entry, &epoch, rustix::fs::AtFlags::empty())
            .unwrap();

        let floor = ensure_floor(&cache, &[&buildroot], &install, &|| Ok(())).unwrap();
        prune_stale(&cache.join("floor"), "other-key", 12 * 3600);
        assert!(entry.is_dir(), "a template handed out just now must survive a prune");
        assert_eq!(floor.tree, entry.join("tree"));
        assert_eq!(floor.bytes, 4242);
        assert_eq!(floor.pending, vec![(PathBuf::from("usr/include"), 0o555)]);
        assert_eq!(floor.installed.len(), 1);
        assert_eq!(floor.installed[0].name, "make");
        assert_eq!(floor.installed[0].release, 1);
    }

    #[test]
    fn prune_stale_reaps_old_other_keys_only() {
        let tmp = tempfile::tempdir().unwrap();
        let floor_root = tmp.path().join("floor");
        for k in ["current", "fresh", "old"] {
            fs::create_dir_all(floor_root.join(k).join("tree")).unwrap();
        }
        // Backdate `old` well past the window; `current`/`fresh` stay new.
        let epoch = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec { tv_sec: 1, tv_nsec: 0 },
            last_modification: rustix::fs::Timespec { tv_sec: 1, tv_nsec: 0 },
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            floor_root.join("old"),
            &epoch,
            rustix::fs::AtFlags::empty(),
        )
        .unwrap();

        prune_stale(&floor_root, "current", 12 * 3600);

        assert!(floor_root.join("current").is_dir(), "current is never reaped");
        assert!(floor_root.join("fresh").is_dir(), "recent other key kept");
        assert!(!floor_root.join("old").exists(), "stale other key reaped");
    }

    fn counting_prepare(calls: &std::sync::atomic::AtomicUsize) -> impl Fn() -> Result<(), Error> + '_ {
        move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    fn build_dirs(floor_root: &Path) -> Vec<String> {
        fs::read_dir(floor_root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".build-"))
            .collect()
    }

    #[test]
    fn ensure_floor_cold_miss_builds_once_then_hits_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let buildroot = tmp.path().join("stage0");
        fs::create_dir_all(buildroot.join("pkgs")).unwrap();
        let cache = tmp.path().join("cache");
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let prepare = counting_prepare(&calls);

        let first = ensure_floor(&cache, &[&buildroot], &[], &prepare).unwrap();
        let key = content_key(&[&buildroot], &[]).unwrap();
        let entry = cache.join("floor").join(&key);
        assert_eq!(first.tree, entry.join("tree"));
        assert!(entry.join("meta.json").is_file(), "the cold path publishes meta.json");
        assert!(first.installed.is_empty());

        let second = ensure_floor(&cache, &[&buildroot], &[], &prepare).unwrap();
        assert_eq!(second.tree, first.tree);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "prepare runs only on the miss");
        assert!(build_dirs(&cache.join("floor")).is_empty(), "no .build- dir is left behind");
    }

    #[test]
    fn ensure_floor_serializes_concurrent_cold_builders_on_one_key() {
        let tmp = tempfile::tempdir().unwrap();
        let buildroot = tmp.path().join("stage0");
        fs::create_dir_all(buildroot.join("pkgs")).unwrap();
        let cache = tmp.path().join("cache");
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(2);

        let trees: Vec<PathBuf> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(|| {
                        let prepare = || {
                            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(200));
                            Ok(())
                        };
                        barrier.wait();
                        ensure_floor(&cache, &[&buildroot], &[], &prepare).unwrap().tree
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        assert_eq!(trees[0], trees[1]);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "one builder extracts, the other waits");
    }

    #[test]
    fn ensure_floor_returns_the_winner_when_its_entry_already_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let buildroot = tmp.path().join("stage0");
        fs::create_dir_all(buildroot.join("pkgs")).unwrap();
        let cache = tmp.path().join("cache");
        let entry = cache.join("floor").join(content_key(&[&buildroot], &[]).unwrap());
        let winner = FloorMeta { bytes: 99, pending: Vec::new(), installed: Vec::new() };
        let prepare = || {
            fs::create_dir_all(entry.join("tree")).unwrap();
            fs::write(entry.join("tree/winner"), b"w").unwrap();
            fs::write(entry.join("meta.json"), serde_json::to_vec(&winner).unwrap()).unwrap();
            Ok(())
        };

        let floor = ensure_floor(&cache, &[&buildroot], &[], &prepare).unwrap();
        assert_eq!(floor.bytes, 99, "the pre-existing winner is returned");
        assert!(entry.join("tree/winner").is_file(), "the winner's tree is untouched");
        assert!(build_dirs(&cache.join("floor")).is_empty(), "the losing build dir is removed");
    }

    #[test]
    fn ensure_floor_propagates_a_prepare_error_and_publishes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let buildroot = tmp.path().join("stage0");
        fs::create_dir_all(buildroot.join("pkgs")).unwrap();
        let cache = tmp.path().join("cache");
        let err = ensure_floor(&cache, &[&buildroot], &[], &|| Err(publish("fetch failed".into())))
            .err()
            .expect("prepare error");
        assert!(err.to_string().contains("fetch failed"), "{err}");
        let entry = cache.join("floor").join(content_key(&[&buildroot], &[]).unwrap());
        assert!(!entry.exists());
    }

    #[test]
    fn retention_falls_back_to_twelve_hours_on_garbage() {
        assert_eq!(retention_from(None), 12 * 3600);
        assert_eq!(retention_from(Some("soon")), 12 * 3600);
        assert_eq!(retention_from(Some("-5")), 12 * 3600);
        assert_eq!(retention_from(Some("60")), 60);
    }

    #[test]
    fn clone_tree_reports_a_failing_copy_binary() {
        if std::process::Command::new("unshare").arg("--version").output().is_err() {
            eprintln!("skipping: unshare not on PATH");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(&src).unwrap();
        let err = clone_tree_with("/bin/false", &src, &tmp.path().join("dest"))
            .expect_err("a failing cp fails the clone");
        assert!(
            matches!(&err, Error::Publish { message } if message.contains("/bin/false floor clone")),
            "{err:?}"
        );
    }
}
