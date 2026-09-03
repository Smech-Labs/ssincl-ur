#![forbid(unsafe_code)]

//! OCI image composition backend for the Ur Project.
//!
//! Produces an OCI-spec-compliant container image from a package
//! closure or a stack of slices. `PerSlice` mode maps each slice to
//! one OCI layer (layer hashes match slice hashes); `Merged` mode
//! collapses the closure into a single layer.
//!
//! Spec: [`docs/components/compose-oci.md`](../../docs/components/compose-oci.md).
//!
//! ## Scaffold status
//!
//! This crate is currently a scaffold: types and the `Composer` trait
//! surface are defined so dependents can compile against it, but every
//! method returns [`Error::Unimplemented`]. See `STATUS.toml` for the
//! design questions that block the move to `implementing`.

use std::path::Path;

use compose_core::{
    Closure, Composer, CompositionOutput, TriggerMode, TriggerResults,
};

mod error;

pub use error::Error;

/// How a closure or slice stack maps onto OCI layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciLayout {
    /// One OCI layer per slice. Layer hashes match the slice hashes.
    PerSlice,
    /// One merged layer for the whole closure.
    Merged,
}

/// A reference to a target registry. Scaffold-level: a single string;
/// will grow into a structured (host, repo, tag, auth) value as
/// `push` is wired up.
#[derive(Debug, Clone)]
pub struct RegistryRef(pub String);

/// Handle to a composed OCI image, returned by `finalize`. Scaffold-
/// level placeholder; real fields land with the implementation
/// (manifest digest, config digest, layer descriptors, ...).
#[derive(Debug)]
pub struct OciImage {
    /// Where the image bytes (OCI image layout) live on disk.
    pub path: std::path::PathBuf,
}

/// OCI composer. Drives the pipeline via the [`Composer`] trait.
#[derive(Debug)]
pub struct OciComposer {
    pub layout: OciLayout,
    pub registry_target: Option<RegistryRef>,
}

/// Construct an [`OciComposer`] from a layout choice.
///
/// Infallible in the scaffold; once payload extraction lands the
/// signature will likely grow a `repo` + `PayloadStore` seam (compose-
/// slice precedent) and become `Result<_, Error>`. Tracked in
/// `STATUS.toml`.
pub fn open(layout: OciLayout) -> OciComposer {
    OciComposer {
        layout,
        registry_target: None,
    }
}

impl Composer for OciComposer {
    fn write_files(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        Err(Error::Unimplemented("write_files").into_compose_core())
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        Err(Error::Unimplemented("apply_drops").into_compose_core())
    }

    fn run_triggers(
        &mut self,
        _mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        Err(Error::Unimplemented("run_triggers").into_compose_core())
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        Err(Error::Unimplemented("finalize").into_compose_core())
    }
}

/// Write a composed [`OciImage`] to `dest` (OCI image-layout directory
/// or `.tar` archive -- to be decided in implementing-phase work).
pub fn write_image(_image: &OciImage, _dest: &Path) -> Result<(), Error> {
    Err(Error::Unimplemented("write_image"))
}

/// Push a composed [`OciImage`] to a registry.
pub fn push(_image: &OciImage, _registry: &RegistryRef) -> Result<(), Error> {
    Err(Error::Unimplemented("push"))
}
