#![forbid(unsafe_code)]

//! `.pkgtar` offline bundle reader and writer.
//!
//! A `.pkgtar` is a tar wrapping the closure of a target package: one or
//! more `pkg-meta` manifests under `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/`,
//! all referenced `data/<sha[:2]>/<sha[2:4]>/<sha>` payload blobs, and a
//! frozen TUF metadata subset under `metadata/`. The layout inside the tar
//! matches the published-repo layout exactly so a bundle extracts straight
//! into a fresh repo directory.
//!
//! Self-verifying: TUF inside the bundle verifies the manifests; manifests
//! verify the data blobs. A bundle produced on one machine extracts and
//! installs cleanly on another that has never seen the network.
//!
//! See `docs/components/pkg-tar.md` and `docs/design/format.md` for the
//! authoritative spec.

mod bundle;
mod common;
mod error;
mod read;
mod write;

pub use bundle::{Closure, Sha256, TufSnapshot};
pub use error::Error;
pub use read::{
    BundleReader, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES, MAX_ZSTD_WINDOW_LOG, ReadOptions,
    read_bundle, read_bundle_with,
};
pub use write::write_bundle;
