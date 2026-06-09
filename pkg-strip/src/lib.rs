#![forbid(unsafe_code)]
//! ELF stripping and debug-symbol separation for urlinux package builds.
//!
//! Runs inside `pkg-build`'s build phase, after install and before
//! `walk_staging` captures file hashes -- stripping mutates binary
//! content, so the manifest must hash the stripped binary that ships.
//! The build-id is read Rust-native via the shared `elf-read` crate; the
//! debug-section separation itself is delegated to `eu-strip` (elfutils)
//! via [`Separator`].
//!
//! Authoritative spec: `docs/design/debuginfo.md`.
//!
//! The debug-tree orchestration ([`scan`], [`strip_entries`],
//! [`strip_tree`]) and pure helpers are implemented; the actual
//! debug-section split is delegated to a [`Separator`]. The wiring into
//! pkg-build's build phase is the remaining step.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;

mod error;
mod layout;

pub use elf_read::is_elf;
pub use error::Error;
pub use layout::{build_id_link_path, build_id_link_target, debug_file_path, eu_strip_argv};

/// Read the GNU build-id from `.note.gnu.build-id`, lowercase-hex encoded.
///
/// `Ok(None)` for a non-ELF input or an ELF that carries no build-id note;
/// `Err` for ELF magic followed by bytes that fail to parse.
pub fn read_build_id(data: &[u8]) -> Result<Option<String>, Error> {
    match elf_read::build_id(data) {
        Ok(raw) => Ok(raw.map(hex::encode)),
        Err(elf_read::Error::NotElf) => Ok(None),
        Err(elf_read::Error::Malformed(msg)) => Err(Error::Elf(msg)),
    }
}

/// One ELF file discovered in a staging tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfScan {
    /// Path relative to the staging root, with a leading `/`.
    pub install_path: String,
    /// Build-id read from the ELF, or `None` if absent or unreadable.
    pub build_id: Option<String>,
}

/// A binary that was stripped, paired with the build-id recorded for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedBinary {
    pub install_path: String,
    pub build_id: Option<String>,
}

/// A non-fatal condition surfaced for maintainer review (e.g. an ELF that
/// shipped without a build-id when one was expected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripWarning {
    pub install_path: String,
    pub message: String,
}

/// Result of stripping a staging tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StripOutcome {
    pub stripped: Vec<StrippedBinary>,
    pub debug_files: Vec<String>,
    pub warnings: Vec<StripWarning>,
}

/// Knobs for a strip pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripConfig {
    /// Warn when an ELF carries no build-id (the toolchain should always
    /// emit one; a missing id usually means a prebuilt blob slipped in).
    pub warn_missing_build_id: bool,
}

impl Default for StripConfig {
    fn default() -> Self {
        Self {
            warn_missing_build_id: true,
        }
    }
}

/// Separates debug data out of an ELF binary into `debug_out`, strips the
/// binary in place, and leaves a `.gnu_debuglink`. Implemented by the caller
/// so the actual `eu-strip` process runs inside pkg-build's sandbox.
pub trait Separator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), Error>;
}

// ELF `e_ident[EI_DATA]` endianness markers, and the one `e_type` value the
// strip pass must never touch.
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const ET_REL: u16 = 1;

/// `e_type` of an ELF image read straight from the header. `None` when the
/// buffer is too short to carry one or `EI_DATA` is not a known endianness.
/// `e_type` sits at offset 16 (`EI_NIDENT`) for both ELFCLASS32 and
/// ELFCLASS64, so a single offset serves both.
fn elf_object_type(data: &[u8]) -> Option<u16> {
    let little = match *data.get(5)? {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        _ => return None,
    };
    let raw = [*data.get(16)?, *data.get(17)?];
    Some(if little {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

/// Walk a staging tree and return every ELF file, sorted by install path.
/// A file with ELF magic but an unreadable build-id is still reported with
/// `build_id: None` -- that is a downstream warning, not a scan failure.
/// Relocatable objects (`ET_REL`) are excluded: see [`scan_dir`].
pub fn scan(staging: &Path) -> Result<Vec<ElfScan>, Error> {
    let mut out = Vec::new();
    scan_dir(staging, staging, &mut out)?;
    out.sort_by(|a, b| a.install_path.cmp(&b.install_path));
    Ok(out)
}

fn scan_dir(root: &Path, dir: &Path, out: &mut Vec<ElfScan>) -> Result<(), Error> {
    let entries = fs::read_dir(dir).map_err(|source| Error::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        if meta.is_dir() {
            scan_dir(root, &path, out)?;
        } else if meta.is_file() {
            // Read only the 4-byte ELF magic first. A staging tree
            // routinely holds large non-ELF payloads (firmware blobs,
            // fonts, archives, data files); slurping each fully into a
            // Vec just to reject it is an OOM hazard on big trees.
            let mut f = fs::File::open(&path).map_err(|source| Error::Io {
                path: path.clone(),
                source,
            })?;
            if !elf_read::is_elf_file(&mut f).map_err(|source| Error::Io {
                path: path.clone(),
                source,
            })? {
                continue;
            }
            // Confirmed ELF: read the rest for the build-id note. The
            // cursor sits at offset 4, so seeding the buffer with the
            // magic and appending continues the file.
            let mut data = b"\x7fELF".to_vec();
            f.read_to_end(&mut data).map_err(|source| Error::Io {
                path: path.clone(),
                source,
            })?;
            // crtbegin.o/crtend.o carry ELF magic but are ET_REL relocatable
            // objects; eu-strip on them destroys link-time sections
            // (__TMC_END__/__FRAME_END__). The spec strips only executables
            // and shared objects -- the same link-time case it already exempts
            // for static archives, which survive only by lacking ELF magic.
            if elf_object_type(&data) == Some(ET_REL) {
                continue;
            }
            let build_id = read_build_id(&data).unwrap_or(None);
            let install_path = install_path_of(root, &path)?;
            out.push(ElfScan {
                install_path,
                build_id,
            });
        }
    }
    Ok(())
}

fn install_path_of(root: &Path, path: &Path) -> Result<String, Error> {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel = rel
        .to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_path_buf()))?;
    Ok(format!("/{rel}"))
}

/// Strip every ELF in `staging`, writing debug data into `/usr/lib/debug`.
/// Convenience wrapper: scans the tree, then strips what it found.
pub fn strip_tree(
    staging: &Path,
    separator: &dyn Separator,
    config: &StripConfig,
) -> Result<StripOutcome, Error> {
    let entries = scan(staging)?;
    strip_entries(staging, &entries, separator, config)
}

/// Strip a known set of ELF entries under `staging`. For each, separate
/// debug data into `/usr/lib/debug/<path>.debug`, then -- when a build-id
/// is present -- create the `/usr/lib/debug/.build-id/<ab>/<rest>.debug`
/// symlink pointing back at it.
///
/// The build-id is a content hash, so byte-identical binaries installed
/// under several names (e.g. glibc's `getconf` spec helpers) share one.
/// Their per-path `.debug` files land at distinct paths, but the
/// build-id-keyed symlink is created once -- the first entry in iteration
/// order wins. `scan` returns entries sorted by install path, so the
/// winning target is deterministic for the production caller.
pub fn strip_entries(
    staging: &Path,
    entries: &[ElfScan],
    separator: &dyn Separator,
    config: &StripConfig,
) -> Result<StripOutcome, Error> {
    let mut outcome = StripOutcome::default();
    let mut linked: BTreeSet<String> = BTreeSet::new();
    for e in entries {
        let debug_rel = debug_file_path(&e.install_path);
        let debug_abs = under(staging, &debug_rel);
        create_parent(&debug_abs)?;
        separator.separate(&under(staging, &e.install_path), &debug_abs)?;
        outcome.debug_files.push(debug_rel);

        match &e.build_id {
            Some(id) => match build_id_link_path(id) {
                Some(link_rel) if linked.insert(id.clone()) => {
                    let link_abs = under(staging, &link_rel);
                    create_parent(&link_abs)?;
                    symlink_file(&build_id_link_target(&e.install_path), &link_abs)?;
                    outcome.debug_files.push(link_rel);
                }
                // Already linked this build-id: a duplicate binary. The
                // existing symlink resolves to an identical .debug.
                Some(_) => {}
                None => outcome.warnings.push(StripWarning {
                    install_path: e.install_path.clone(),
                    message: format!("build-id {id:?} too short for a .build-id symlink"),
                }),
            },
            None if config.warn_missing_build_id => outcome.warnings.push(StripWarning {
                install_path: e.install_path.clone(),
                message: "ELF has no build-id; .build-id symlink skipped".into(),
            }),
            None => {}
        }

        outcome.stripped.push(StrippedBinary {
            install_path: e.install_path.clone(),
            build_id: e.build_id.clone(),
        });
    }
    outcome.debug_files.sort();
    Ok(outcome)
}

fn under(staging: &Path, install_path: &str) -> std::path::PathBuf {
    staging.join(install_path.trim_start_matches('/'))
}

fn create_parent(path: &Path) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn symlink_file(target: &str, link: &Path) -> Result<(), Error> {
    std::os::unix::fs::symlink(target, link).map_err(|source| Error::Io {
        path: link.to_path_buf(),
        source,
    })
}

/// Default [`Separator`] that shells out to `eu-strip`. pkg-build supplies its
/// own sandboxed implementation; this one is for use outside the sandbox.
pub struct EuStripSeparator;

impl Separator for EuStripSeparator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), Error> {
        let (Some(input_s), Some(debug_s)) = (input.to_str(), debug_out.to_str()) else {
            return Err(Error::NonUtf8Path(input.to_path_buf()));
        };
        let argv = eu_strip_argv(input_s, debug_s);
        let status = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .status()
            .map_err(|source| Error::Separator {
                input: input.to_path_buf(),
                message: format!("spawning eu-strip: {source}"),
            })?;
        if !status.success() {
            return Err(Error::Separator {
                input: input.to_path_buf(),
                message: format!("eu-strip exited with {status}"),
            });
        }
        Ok(())
    }
}
