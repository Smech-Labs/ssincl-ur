use std::io::Write;
use std::path::Path;

use pkg_format::{FileEntry, Manifest};
use tar::{EntryType, Header};

use crate::Error;
use crate::error::io_at;
use crate::path::manifest_to_relative;

/// Fixed multithreaded-zstd framing. Pinned (not left at zstd's auto
/// defaults) so the compressed bytes are a function of the content
/// alone, never of the worker count: a payload built with `workers=1`
/// on a small box and `workers=16` on a build farm node is byte-
/// identical. JobSize partitions the frame; OverlapSizeLog fixes the
/// per-job prefix. `tests/mt_determinism.rs` proves the independence.
const PAYLOAD_JOB_SIZE: u32 = 8 << 20;
const PAYLOAD_OVERLAP_LOG: u32 = 6;

/// Knobs for [`write_payload_with`]. `workers` is the zstd worker count
/// -- wire it to the build job's `-j` budget so packaging a multi-GB
/// debug subpackage uses the same cores the compile did, no more.
#[derive(Debug, Clone, Copy)]
pub struct PayloadOpts {
    pub workers: u32,
}

impl Default for PayloadOpts {
    fn default() -> Self {
        Self { workers: 1 }
    }
}

pub fn write_payload<W: Write>(staging: &Path, manifest: &Manifest, out: W) -> Result<(), Error> {
    write_payload_with(staging, manifest, out, PayloadOpts::default())
}

pub fn write_payload_with<W: Write>(
    staging: &Path,
    manifest: &Manifest,
    out: W,
    opts: PayloadOpts,
) -> Result<(), Error> {
    let mut encoder = zstd::stream::write::Encoder::new(out, 0)?;
    // Always the multithreaded code path (even at one worker) so the
    // framing -- and therefore the bytes -- does not change with the
    // core budget. NbWorkers only schedules; JobSize/OverlapSizeLog
    // fix the output.
    encoder.multithread(opts.workers.max(1))?;
    encoder.set_parameter(zstd::stream::raw::CParameter::JobSize(PAYLOAD_JOB_SIZE))?;
    encoder.set_parameter(zstd::stream::raw::CParameter::OverlapSizeLog(
        PAYLOAD_OVERLAP_LOG,
    ))?;
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);

    for fe in &manifest.files {
        let rel = manifest_to_relative(fe.path())?;
        // Skip the root-directory entry ("/" -> rel == ""): the
        // destination root materializes it implicitly. We don't
        // emit a tar entry for it; the reader pre-marks it as
        // seen so strict tar/manifest correspondence still holds.
        // Only Directory entries can have rel == "" -- a Regular
        // or Symlink at "/" would mean clobbering the dest root,
        // which is nonsensical.
        if rel.is_empty() {
            match fe {
                FileEntry::Directory(_) => continue,
                _ => return Err(Error::InvalidManifestPath(fe.path().to_string())),
            }
        }
        match fe {
            FileEntry::Regular(r) => write_regular(&mut builder, staging, rel, r)?,
            FileEntry::Symlink(s) => write_symlink(&mut builder, rel, s)?,
            FileEntry::Directory(d) => write_directory(&mut builder, rel, d)?,
        }
    }

    let encoder = builder.into_inner()?;
    encoder.finish()?;
    Ok(())
}

fn fill_common(header: &mut Header, mode: u32, size: u64) {
    header.set_mode(mode);
    header.set_size(size);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("").ok();
    header.set_groupname("").ok();
    header.set_device_major(0).ok();
    header.set_device_minor(0).ok();
}

fn write_regular<W: Write>(
    builder: &mut tar::Builder<W>,
    staging: &Path,
    rel: &str,
    r: &pkg_format::RegularFile,
) -> Result<(), Error> {
    let src = staging.join(rel);
    let mut f = std::fs::File::open(&src).map_err(io_at("open", &src))?;
    let metadata = f.metadata().map_err(io_at("stat", &src))?;
    if metadata.len() != r.size {
        return Err(Error::StagingSizeMismatch {
            path: r.path.clone(),
            expected: r.size,
            actual: metadata.len(),
        });
    }
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    fill_common(&mut header, r.mode, r.size);
    // append_data sets the path (emitting a GNU long-name entry when
    // it exceeds the 100-byte tar name field) and the checksum, then
    // streams the data. set_path on a GNU header does NOT do this --
    // it errors at >100 bytes -- which gcc's deep pb_ds header tree
    // (paths >100 bytes, no single component oversized) trips.
    builder.append_data(&mut header, rel, &mut f)?;
    Ok(())
}

fn write_symlink<W: Write>(
    builder: &mut tar::Builder<W>,
    rel: &str,
    s: &pkg_format::SymlinkEntry,
) -> Result<(), Error> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Symlink);
    fill_common(&mut header, 0o777, 0);
    // append_link sets both the path and the link target, emitting
    // GNU long-name / long-link entries for either when they exceed
    // the 100-byte fields. Mirrors write_regular's reasoning.
    builder.append_link(&mut header, rel, Path::new(&s.target))?;
    Ok(())
}

fn write_directory<W: Write>(
    builder: &mut tar::Builder<W>,
    rel: &str,
    d: &pkg_format::DirectoryEntry,
) -> Result<(), Error> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    fill_common(&mut header, d.mode, 0);
    // append_data handles long directory paths the same way; see
    // write_regular.
    builder.append_data(&mut header, rel, std::io::empty())?;
    Ok(())
}
