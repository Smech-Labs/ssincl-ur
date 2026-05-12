use std::io::Write;

use crate::bundle::{Closure, TufSnapshot};
use crate::error::Error;

/// Serialize `closure` plus `tuf_snapshot` into a `.pkgtar` byte stream
/// written to `out`.
///
/// The tar entries are laid out exactly as the published repo:
/// `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta` for each manifest,
/// `data/<sha[:2]>/<sha[2:4]>/<sha>` for each blob, plus
/// `metadata/{targets,snapshot,timestamp}.json` from the snapshot. Entry
/// order is sorted by path so byte-identical inputs round-trip to the
/// same bundle bytes. Compression: zstd inside the tar.
///
/// The writer enforces: every `sha256` referenced from any manifest in
/// `closure.manifests` has a matching `data_blobs` entry, every blob's
/// bytes hash to its key, and the snapshot's role JSON parses as a
/// pkg-tuf `Signed<T>` envelope.
///
/// Scaffold: currently returns `Error::NotImplemented("write_bundle")`.
pub fn write_bundle<W: Write>(
    closure: &Closure,
    tuf_snapshot: &TufSnapshot,
    out: W,
) -> Result<(), Error> {
    let _ = (closure, tuf_snapshot, out);
    Err(Error::NotImplemented("write_bundle"))
}
