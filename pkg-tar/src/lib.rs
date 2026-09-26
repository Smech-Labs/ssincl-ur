#![forbid(unsafe_code)]

//! `.pkgtar` offline bundle reader and writer: a package closure laid out
//! as a published repo inside a zstd-framed tar. The reader checks blobs
//! against manifest hashes and sizes; manifest signatures and the TUF chain
//! need a trust root that does not travel in the bundle. Spec:
//! `docs/components/pkg-tar.md`.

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
