#![forbid(unsafe_code)]
//! ELF stripping and debug-symbol separation for Ur Project package builds.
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
//! The debug-tree orchestration ([`scan`], [`strip_entries`]) and pure
//! helpers are implemented; the actual
//! debug-section split is delegated to a [`Separator`]. The `debugsrc`
//! subpackage ([`generate_debugsrc`]) mirrors that shape: it copies the
//! DWARF-referenced sources into `/usr/src/debug/<name>-<version>/` and
//! delegates the comp-dir rewrite + source-list extraction to a
//! [`DebugEditor`] (backed by `debugedit`).
//!
//! A pass runs the three in a fixed order, and the order is load-bearing:
//!
//! ```text
//! scan -> generate_debugsrc (rewrites DWARF) -> strip_entries (splits and
//!         stamps the debuglink CRC) -> verify_debug_links
//! ```
//!
//! The `.gnu_debuglink` CRC is computed over the `.debug` file at split time
//! and gdb silently discards a debug file that no longer matches it, so
//! nothing may edit the DWARF after the split. [`verify_debug_links`] is the
//! check that fails loudly if anything does.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

mod debuglink;
mod error;
mod layout;

pub use debuglink::verify_debug_links;
pub use error::Error;
pub use layout::{
    build_id_link_path, build_id_link_target, debug_file_path, debugedit_argv, debugsrc_dest_path,
    debugsrc_dir, eu_strip_argv, is_strip_exempt,
};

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
    /// Why the build-id note could not be parsed, when it could not.
    pub build_id_error: Option<String>,
}

/// A binary that was stripped, paired with the build-id recorded for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedBinary {
    pub install_path: String,
    pub build_id: Option<String>,
    /// Install path of the `.debug` this binary's `.gnu_debuglink` resolves
    /// to. Its own mirrored path, except for a hardlink alias, which shares
    /// the `.debug` of the name that was stripped -- see [`strip_entries`].
    pub debug_file: String,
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
/// `build_id: None` and the parse error kept -- a downstream warning, not a
/// scan failure.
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
            let (build_id, build_id_error) = match read_build_id(&data) {
                Ok(id) => (id, None),
                Err(e) => (None, Some(e.to_string())),
            };
            let install_path = install_path_of(root, &path)?;
            out.push(ElfScan {
                install_path,
                build_id,
                build_id_error,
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

/// Map each install path that is a second name for an inode already listed
/// to the first name that reached it. A path absent from the map is one to
/// strip; a path present in it must be left alone.
///
/// A hardlink pair is one file, so `eu-strip` has to run over it once.
/// A second run finds no debug sections left, writes a stub `.debug`, and
/// -- because `.gnu_debuglink` lives in the shared inode -- repoints *every*
/// name at that stub, orphaning the real debug file the first run wrote.
/// Nothing in either tool fails; the `debug` subpackage just ships symbols
/// gdb will not use. qttools installs `qtdiag` and `qtdiag6` this way and
/// [`verify_debug_links`] is what turned it into a visible build failure.
///
/// Byte-identical files at distinct inodes are deliberately *not* folded
/// together here: each is its own file on the installed system, each needs
/// its own `.debug`, and stripping one does not touch the other.
///
/// A path whose metadata cannot be read is reported as no alias -- the
/// strip that follows opens the same file and raises the real error.
fn hardlink_aliases(staging: &Path, entries: &[ElfScan]) -> BTreeMap<String, String> {
    let mut first: HashMap<(u64, u64), &str> = HashMap::new();
    let mut aliases = BTreeMap::new();
    for e in entries {
        let Ok(meta) = fs::symlink_metadata(under(staging, &e.install_path)) else {
            continue;
        };
        // The overwhelming majority of a staging tree is unlinked-once;
        // skip the bookkeeping for it.
        if meta.nlink() < 2 {
            continue;
        }
        match first.entry((meta.dev(), meta.ino())) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(&e.install_path);
            }
            std::collections::hash_map::Entry::Occupied(o) => {
                aliases.insert(e.install_path.clone(), (*o.get()).to_string());
            }
        }
    }
    aliases
}

/// Strip a known set of ELF entries under `staging`. For each, separate
/// debug data into `/usr/lib/debug/<path>.debug`, then -- when a build-id
/// is present -- create the `/usr/lib/debug/.build-id/<ab>/<rest>.debug`
/// symlink pointing back at it.
///
/// This is the last step that may touch a binary's DWARF. The separator
/// stamps a `.gnu_debuglink` CRC over the `.debug` it just wrote, so any
/// later rewrite of that file invalidates the link; [`generate_debugsrc`]
/// therefore runs *before* this, not after.
///
/// Two kinds of duplicate reach this function, and they are not the same
/// thing:
///
/// - **One inode under several names** (a hardlink pair, e.g. qttools'
///   `qtdiag`/`qtdiag6`). Stripped once, by the first name in iteration
///   order; see `hardlink_aliases` for what a second pass destroys. The
///   other names ship no `.debug` of their own and resolve through the one
///   the shared `.gnu_debuglink` names.
/// - **Distinct inodes with identical content** (glibc's `getconf` spec
///   helpers), which share a content-derived build-id. Each is stripped on
///   its own and gets its own `.debug`; only the build-id-keyed symlink is
///   deduplicated, the first entry in iteration order winning.
///
/// Both tie-breaks are "first in iteration order", so `scan`'s sort by
/// install path makes the outcome deterministic for the production caller.
pub fn strip_entries(
    staging: &Path,
    entries: &[ElfScan],
    separator: &dyn Separator,
    config: &StripConfig,
) -> Result<StripOutcome, Error> {
    let aliases = hardlink_aliases(staging, entries);
    let mut outcome = StripOutcome::default();
    let mut linked: BTreeSet<String> = BTreeSet::new();
    for e in entries {
        let alias_of = aliases.get(&e.install_path);
        let debug_rel = debug_file_path(alias_of.map_or(e.install_path.as_str(), String::as_str));
        if alias_of.is_none() {
            let debug_abs = under(staging, &debug_rel);
            create_parent(&debug_abs)?;
            let bin_abs = under(staging, &e.install_path);
            separator.separate(&bin_abs, &debug_abs)?;
            if let Some(id) = &e.build_id {
                check_build_id_kept(&bin_abs, id)?;
            }
            outcome.debug_files.push(debug_rel.clone());
        }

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
            None if e.build_id_error.is_some() => outcome.warnings.push(StripWarning {
                install_path: e.install_path.clone(),
                message: format!(
                    "build-id unreadable ({}); .build-id symlink skipped",
                    e.build_id_error.as_deref().unwrap_or_default()
                ),
            }),
            None if config.warn_missing_build_id => outcome.warnings.push(StripWarning {
                install_path: e.install_path.clone(),
                message: "ELF has no build-id; .build-id symlink skipped".into(),
            }),
            None => {}
        }

        outcome.stripped.push(StrippedBinary {
            install_path: e.install_path.clone(),
            build_id: e.build_id.clone(),
            debug_file: debug_rel,
        });
    }
    outcome.debug_files.sort();
    Ok(outcome)
}

// The .build-id symlink is keyed on the id read before the split; a separator
// that drops or rewrites the note would leave it naming the wrong binary.
fn check_build_id_kept(bin_abs: &Path, expected: &str) -> Result<(), Error> {
    let data = fs::read(bin_abs).map_err(|source| Error::Io {
        path: bin_abs.to_path_buf(),
        source,
    })?;
    let after = read_build_id(&data)?;
    if after.as_deref() != Some(expected) {
        return Err(Error::Separator {
            input: bin_abs.to_path_buf(),
            message: format!("build-id changed by the split: {expected:?} before, {after:?} after"),
        });
    }
    Ok(())
}

pub(crate) fn under(staging: &Path, install_path: &str) -> std::path::PathBuf {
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
    let io = |source| Error::Io {
        path: link.to_path_buf(),
        source,
    };
    match std::os::unix::fs::symlink(target, link) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = fs::read_link(link).map_err(io)?;
            if existing == Path::new(target) {
                return Ok(());
            }
            Err(io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("staging already has this link pointing at {existing:?}, not {target:?}"),
            )))
        }
        r => r.map_err(io),
    }
}

/// Identity and locations needed to generate the `debugsrc` subpackage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugsrcConfig {
    /// Package name; with `version` it names `/usr/src/debug/<name>-<version>`.
    pub name: String,
    pub version: String,
    /// The DWARF comp-dir prefix passed to the editor's `-b` (the `/build`
    /// pivot). debugedit rewrites this prefix to the shipped dest dir and
    /// strips it from the source list it emits.
    pub base_dir: String,
    /// Host directory the emitted (base-stripped, relative) source paths are
    /// read from -- the build-tree root that `base_dir` maps to on disk.
    /// Equals `base_dir` when no sandbox pivot is in effect.
    pub source_root: PathBuf,
}

/// Result of a debugsrc pass over a staging tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugsrcOutcome {
    /// Install paths under `/usr/src/debug/<name>-<version>/` copied into
    /// staging, sorted and de-duplicated.
    pub sources: Vec<String>,
    pub warnings: Vec<StripWarning>,
}

/// Rewrites `DW_AT_comp_dir`/`DW_AT_name` in `elf` from `base_dir` to
/// `dest_dir` and writes the list of DWARF-referenced source files to
/// `list_out`. Implemented by the caller so the actual `debugedit` process
/// runs inside pkg-build's sandbox. Symmetric to [`Separator`].
///
/// `elf` is the unstripped binary, not a separated `.debug`: see
/// [`generate_debugsrc`] for why the order cannot be the other way round.
pub trait DebugEditor {
    fn rewrite_and_list(
        &self,
        elf: &Path,
        base_dir: &str,
        dest_dir: &str,
        list_out: &Path,
    ) -> Result<(), Error>;
}

/// Copy the DWARF-referenced sources of every ELF into staging under
/// `/usr/src/debug/<name>-<version>/`, and rewrite the comp-dir in each
/// binary's DWARF so the recorded paths resolve there.
///
/// **Runs before [`strip_entries`], against the unstripped binaries.** The
/// order is load-bearing, not a preference. `eu-strip -f` stamps a
/// `.gnu_debuglink` into the stripped binary holding a CRC-32 of the `.debug`
/// file as it stands at that instant; gdb recomputes that CRC and silently
/// discards a debug file that disagrees. Editing the DWARF afterwards -- which
/// is exactly what the comp-dir rewrite does -- leaves the CRC describing
/// bytes that no longer exist, and every `debug` subpackage built that way is
/// unusable with no diagnostic anywhere. Rewriting first means the `.debug`
/// eu-strip separates already carries the shipped paths, so the CRC it stamps
/// is correct by construction. (This is also the order elfutils' own
/// `find-debuginfo` uses.) [`verify_debug_links`] is the guard that keeps the
/// two steps from drifting back apart.
///
/// The editor is invoked without `-i`, so it does not touch the build-id note:
/// the id [`scan`] already read stays the id the stripped binary and its
/// `.debug` both carry.
///
/// `binaries` is [`scan`]'s output, with the caller's exemptions applied. A
/// referenced source that is not under `base_dir`, or that is absent on disk
/// (generated or temporary), is skipped with a warning rather than failing the
/// pass. Sources shared across binaries are copied once, and a hardlinked
/// second name is mined once -- the rewrite already landed in the shared
/// inode, so a second pass has no comp-dir left to match and lists nothing.
pub fn generate_debugsrc(
    staging: &Path,
    binaries: &[ElfScan],
    editor: &dyn DebugEditor,
    config: &DebugsrcConfig,
) -> Result<DebugsrcOutcome, Error> {
    let dest_dir = debugsrc_dir(&config.name, &config.version);
    let aliases = hardlink_aliases(staging, binaries);
    let mut outcome = DebugsrcOutcome::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for b in binaries {
        let bin_abs = under(staging, &b.install_path);
        if !bin_abs.is_file() || aliases.contains_key(&b.install_path) {
            continue;
        }
        let list_abs = srclist_path(&bin_abs);
        editor.rewrite_and_list(&bin_abs, &config.base_dir, &dest_dir, &list_abs)?;
        // Removed whether or not the list parses: the scratch file sits in
        // the staging tree, and a leftover would ship.
        let rels = read_source_list(&list_abs);
        let removed = match fs::remove_file(&list_abs) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Io {
                path: list_abs.clone(),
                source: e,
            }),
            _ => Ok(()),
        };
        let rels = rels?;
        removed?;

        for rel in rels {
            // debugedit's -l lists directory entries (trailing slash) next to
            // the source files; they are not sources to copy -- skip silently
            // rather than warn, so the log is not flooded on large packages.
            if rel.ends_with('/') {
                continue;
            }
            let Some(dest_rel) = debugsrc_dest_path(&dest_dir, &rel) else {
                outcome.warnings.push(StripWarning {
                    install_path: rel,
                    message: "debugedit listed an unsafe or non-relative source path; skipped".into(),
                });
                continue;
            };
            if !seen.insert(dest_rel.clone()) {
                continue;
            }
            if symlink_on_path(staging, &dest_rel)? {
                outcome.warnings.push(StripWarning {
                    install_path: dest_rel,
                    message: "staging already has a symlink on this debugsrc path; copy skipped".into(),
                });
                continue;
            }
            let src = config.source_root.join(&rel);
            if copy_source(&src, &under(staging, &dest_rel))? {
                outcome.sources.push(dest_rel);
            } else {
                outcome.warnings.push(StripWarning {
                    install_path: rel,
                    message: "DWARF-referenced source absent on disk; debugsrc copy skipped".into(),
                });
            }
        }
    }
    outcome.sources.sort();
    Ok(outcome)
}

/// Whether any existing component of `install_path` under `staging` is a
/// symlink; copying through one could write outside the staging tree.
fn symlink_on_path(staging: &Path, install_path: &str) -> Result<bool, Error> {
    let mut p = staging.to_path_buf();
    for c in install_path.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => return Ok(true),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(source) => return Err(Error::Io { path: p, source }),
        }
    }
    Ok(false)
}

/// The scratch list-file path debugedit writes the source list to, beside the
/// binary it mines. Removed after the list is read; never ships.
fn srclist_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(".srclist");
    PathBuf::from(name)
}

/// Read a debugedit source list: entries separated by NUL (debugedit's `-l`
/// format) or newline, with empties dropped.
fn read_source_list(path: &Path) -> Result<Vec<String>, Error> {
    let bytes = fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let text = String::from_utf8(bytes).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("source list is not UTF-8: {e}"),
        ),
    })?;
    Ok(text
        .split(['\0', '\n'])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

/// Copy one source file into staging. `Ok(false)` when the source is absent or
/// is not a regular file (generated, temporary, or a symlink) -- the caller
/// turns that into a warning, not a failure.
fn copy_source(src: &Path, dest: &Path) -> Result<bool, Error> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(Error::Io {
                path: src.to_path_buf(),
                source,
            })
        }
    };
    if !meta.is_file() {
        return Ok(false);
    }
    create_parent(dest)?;
    fs::copy(src, dest).map_err(|source| Error::Io {
        path: src.to_path_buf(),
        source,
    })?;
    Ok(true)
}
