#![forbid(unsafe_code)]

//! Squashfs composition backend: a closure as one reproducible read-only
//! squashfs root filesystem image. Spec: `docs/components/compose-squashfs.md`.

use std::path::{Path, PathBuf};

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};

mod error;
mod mksquashfs;
mod walk;

pub use error::Error;

pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

/// What every inode timestamp and the superblock time are pinned to.
/// Equal to compose-disk's `mtime::ROOT_EPOCH_SECS`, for the same reason.
/// Must also equal the mtime triggers-runner pins prebake read paths to:
/// fc-cache records those, and any other value leaves every cache stale.
pub const IMAGE_EPOCH_SECS: u64 = 1;

/// Oldest squashfs-tools whose mksquashfs has `-reproducible`,
/// `-root-uid`/`-root-gid`/`-root-mode` and `-mkfs-time`/`-all-time`.
pub const MIN_MKSQUASHFS: (u32, u32) = (4, 6);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Gzip { level: Option<u8> },
    Xz,
    Zstd { level: Option<u8> },
    Lz4,
    Lzo { level: Option<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SquashfsOptions {
    pub compression: Compression,
    /// Bytes. A power of two from 4 KiB to 1 MiB.
    pub block_size: u32,
}

pub const MIN_BLOCK_SIZE: u32 = 4 * 1024;
pub const MAX_BLOCK_SIZE: u32 = 1024 * 1024;

impl Default for SquashfsOptions {
    /// mksquashfs's own defaults, and readable by any kernel with
    /// CONFIG_SQUASHFS: zlib is the one decompressor it always has.
    fn default() -> Self {
        Self {
            compression: Compression::Gzip { level: None },
            block_size: 128 * 1024,
        }
    }
}

impl SquashfsOptions {
    /// xz and lz4 take no level, so the type already refuses one there.
    pub fn validate(&self) -> Result<(), Error> {
        let (name, max, level) = match self.compression {
            Compression::Gzip { level } => ("gzip", 9, level),
            Compression::Zstd { level } => ("zstd", 22, level),
            Compression::Lzo { level } => ("lzo", 9, level),
            Compression::Xz | Compression::Lz4 => ("", 0, None),
        };
        if let Some(l) = level {
            if !(1..=max).contains(&l) {
                return Err(Error::InvalidOption(format!(
                    "{name} compression level {l} is outside 1..={max}"
                )));
            }
        }
        let b = self.block_size;
        if !b.is_power_of_two() || !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&b) {
            return Err(Error::InvalidOption(format!(
                "block size {b} is not a power of two from {MIN_BLOCK_SIZE} to {MAX_BLOCK_SIZE} bytes"
            )));
        }
        Ok(())
    }
}

pub struct SquashfsComposer<'r, 's> {
    staging_dir: PathBuf,
    output: PathBuf,
    opts: SquashfsOptions,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
}

/// `output` is the artifact path, taken literally. It must not lie inside
/// `staging_dir`, checked on resolved paths.
pub fn open<'r, 's>(
    staging_dir: &Path,
    output: &Path,
    opts: SquashfsOptions,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<SquashfsComposer<'r, 's>, Error> {
    opts.validate()?;
    check_output_outside(staging_dir, output)?;
    Ok(SquashfsComposer {
        staging_dir: staging_dir.to_path_buf(),
        output: output.to_path_buf(),
        opts,
        repo,
        store,
    })
}

impl SquashfsComposer<'_, '_> {
    pub fn output_path(&self) -> &Path {
        &self.output
    }
}

impl Composer for SquashfsComposer<'_, '_> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        compose_core::extract_closure(closure, self.repo, self.store, &self.staging_dir)?;
        // Before prebake, so the triggers see the package database and the
        // image carries it.
        compose_core::record_installed(&self.staging_dir, closure, self.repo)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // Drops are staged payload files; the prebake triggers realize them.
        Ok(())
    }

    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, compose_core::Error> {
        if mode != TriggerMode::Prebake {
            return Ok(TriggerResults::default());
        }
        let changed = walk::changed_paths(&self.staging_dir).map_err(Error::into_compose_core)?;
        Ok(compose_core::run_prebake_triggers(
            &self.staging_dir,
            &changed,
        ))
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        build_squashfs(&self.staging_dir, &self.output, &self.opts)
            .map_err(Error::into_compose_core)?;
        Ok(CompositionOutput {
            artifact: self.output,
            triggers: TriggerResults::default(),
        })
    }
}

/// Manual because the payload store is a trait object without `Debug`.
impl std::fmt::Debug for SquashfsComposer<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SquashfsComposer")
            .field("staging_dir", &self.staging_dir)
            .field("output", &self.output)
            .field("opts", &self.opts)
            .finish()
    }
}

/// Build `output` from an already-staged tree. Returns the image size.
/// Public so a caller with a staged tree can image it without a closure.
pub fn build_squashfs(staging: &Path, output: &Path, opts: &SquashfsOptions) -> Result<u64, Error> {
    mksquashfs::build_with(Path::new("mksquashfs"), staging, output, opts)
}

/// `p` with its deepest existing ancestor canonicalized and the rest applied
/// lexically. Copied from compose-oci's private helper.
fn resolved(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let comps: Vec<Component> = abs.components().collect();
    for split in (0..=comps.len()).rev() {
        let head: PathBuf = comps[..split].iter().collect();
        let Ok(mut out) = head.canonicalize() else {
            continue;
        };
        for c in &comps[split..] {
            match c {
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(n) => out.push(n),
                _ => {}
            }
        }
        return out;
    }
    abs
}

fn check_output_outside(staging: &Path, output: &Path) -> Result<(), Error> {
    if resolved(output).starts_with(resolved(staging)) {
        return Err(Error::OutputInsideStaging {
            output: output.into(),
            staging: staging.into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(compression: Compression, block_size: u32) -> SquashfsOptions {
        SquashfsOptions {
            compression,
            block_size,
        }
    }

    fn gz(level: u8) -> Compression {
        Compression::Gzip { level: Some(level) }
    }

    #[test]
    fn the_default_is_gzip_at_its_own_level_in_128k_blocks() {
        let d = SquashfsOptions::default();
        assert_eq!(d.compression, Compression::Gzip { level: None });
        assert_eq!(d.block_size, 131_072);
        d.validate().unwrap();
    }

    #[test]
    fn levels_are_checked_at_both_edges_for_each_compression() {
        let k = 128 * 1024;
        let cases: [(fn(Option<u8>) -> Compression, u8); 3] = [
            (|level| Compression::Gzip { level }, 9),
            (|level| Compression::Zstd { level }, 22),
            (|level| Compression::Lzo { level }, 9),
        ];
        for (mk, max) in cases {
            for ok in [None, Some(1), Some(max)] {
                opts(mk(ok), k)
                    .validate()
                    .unwrap_or_else(|e| panic!("{:?}: {e}", mk(ok)));
            }
            for bad in [0, max + 1, u8::MAX] {
                let r = opts(mk(Some(bad)), k).validate();
                match r {
                    Err(Error::InvalidOption(m)) => {
                        assert!(m.contains(&format!("level {bad}")), "{m}")
                    }
                    other => panic!("{:?}: expected InvalidOption, got {other:?}", mk(Some(bad))),
                }
            }
        }
        opts(Compression::Xz, k).validate().unwrap();
        opts(Compression::Lz4, k).validate().unwrap();
    }

    #[test]
    fn block_sizes_are_powers_of_two_from_4k_to_1m() {
        for ok in [4 * 1024, 8 * 1024, 128 * 1024, 1024 * 1024] {
            opts(gz(6), ok)
                .validate()
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            0,
            2 * 1024,
            4 * 1024 - 1,
            96 * 1024,
            1024 * 1024 + 1,
            2 * 1024 * 1024,
        ] {
            match opts(gz(6), bad).validate() {
                Err(Error::InvalidOption(m)) => {
                    assert!(m.contains(&format!("block size {bad}")), "{m}")
                }
                other => panic!("{bad}: expected InvalidOption, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_level_error_names_the_compression_and_range() {
        let e = opts(Compression::Zstd { level: Some(23) }, 4096)
            .validate()
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "compose-squashfs: zstd compression level 23 is outside 1..=22"
        );
    }

    #[test]
    fn an_output_inside_staging_is_refused_however_it_is_spelled() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("img.staging");
        std::fs::create_dir_all(staging.join("usr")).unwrap();
        std::os::unix::fs::symlink(&staging, t.path().join("alias")).unwrap();
        for out in [
            staging.join("o.squashfs"),
            staging.join("usr/../o.squashfs"),
            staging.join("not/yet/o.squashfs"),
            t.path().join("alias/o.squashfs"),
            t.path().join("x/../img.staging/o.squashfs"),
            staging.clone(),
        ] {
            match check_output_outside(&staging, &out) {
                Err(Error::OutputInsideStaging { output, .. }) => assert_eq!(output, out),
                other => panic!("{out:?}: expected OutputInsideStaging, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_output_beside_staging_is_accepted() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("img.staging");
        std::fs::create_dir_all(&staging).unwrap();
        for out in [
            t.path().join("img.squashfs"),
            t.path().join("img.staging2"),
            t.path().join("img.staging/../img.squashfs"),
        ] {
            check_output_outside(&staging, &out).unwrap_or_else(|e| panic!("{out:?}: {e}"));
        }
    }

    #[test]
    fn a_staging_dir_reached_through_a_symlinked_parent_still_contains_its_output() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        std::fs::create_dir_all(real.join("img.staging")).unwrap();
        std::os::unix::fs::symlink(&real, t.path().join("link")).unwrap();
        let r = check_output_outside(
            &t.path().join("link/img.staging"),
            &real.join("img.staging/o"),
        );
        assert!(matches!(r, Err(Error::OutputInsideStaging { .. })), "{r:?}");
    }

    struct NoStore;
    impl PayloadStore for NoStore {
        fn open(&self, sha256: &str) -> std::io::Result<Box<dyn std::io::Read + '_>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                sha256.to_string(),
            ))
        }
    }

    #[test]
    fn open_checks_options_and_output_placement_and_keeps_the_output_literal() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("img.staging");
        std::fs::create_dir_all(&staging).unwrap();
        let repo = RepoIndex::new();
        let out = t.path().join("img.squashfs");

        let c = open(&staging, &out, SquashfsOptions::default(), &repo, &NoStore).unwrap();
        assert_eq!(c.output_path(), out);
        let dbg = format!("{c:?}");
        assert!(
            dbg.contains("img.staging") && dbg.contains("img.squashfs") && dbg.contains("Gzip"),
            "{dbg}"
        );

        let bad = opts(gz(10), 128 * 1024);
        assert!(matches!(
            open(&staging, &out, bad, &repo, &NoStore),
            Err(Error::InvalidOption(_))
        ));
        let inside = staging.join("o.squashfs");
        let r = open(
            &staging,
            &inside,
            SquashfsOptions::default(),
            &repo,
            &NoStore,
        );
        assert!(matches!(r, Err(Error::OutputInsideStaging { .. })));
    }

    #[test]
    fn resolved_keeps_a_relative_path_absolute() {
        assert!(resolved(Path::new("relative/x")).is_absolute());
    }
}
