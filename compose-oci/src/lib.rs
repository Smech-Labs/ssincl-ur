#![forbid(unsafe_code)]

//! OCI image composition backend for the Ur Project.
//!
//! Produces an OCI-spec-compliant container image from a package closure.
//! `Merged` mode collapses the closure into a single layer; `PerSlice`
//! (one OCI layer per slice, layer hashes matching slice hashes) needs a
//! stack of built slices as its input and is not implemented yet.
//!
//! Spec: [`docs/components/compose-oci.md`](../../docs/components/compose-oci.md).
//! This crate implements [`compose_core::Composer`]; the shared pipeline
//! (signature verify -> write_files -> apply_drops -> run_triggers ->
//! finalize) lives in `compose-core`.
//!
//! ## Output shape
//!
//! `finalize` writes an OCI **image-layout directory** -- `oci-layout`,
//! `index.json`, and a `blobs/sha256/` store holding the layer, the image
//! config and the manifest. That is the shape a registry client pushes
//! from and the shape [`bundle::unpack`] reads to produce something a
//! runtime can execute. [`write_image`] tars the directory up for
//! transport.
//!
//! With [`OciArtifact::RootfsTarGz`], `finalize` instead writes the layer
//! tar gzip-compressed as a single file: the shape WSL imports as a
//! distribution. Same staged tree, same prebake, same package database --
//! only the container differs.
//!
//! ## Trigger model
//!
//! OCI is an offline backend: the caller passes
//! [`compose_core::TriggerMode::Prebake`]. Triggers run during
//! composition against the staged tree, so the caches they generate
//! (ldconfig, sysusers, tmpfiles, ...) are inside the layer and hashed
//! into its digest. The container never runs them.
//!
//! ## Spec divergences
//!
//! - The spec's `open(layout)` cannot extract payload bytes: a closure
//!   carries manifest references, not content. [`open_at`] threads the
//!   `repo` + [`PayloadStore`] seam that compose-slice and compose-fhs
//!   already established.
//! - The spec lists `compose-slice` as a dependency, for slice -> layer
//!   conversion. `Merged` needs nothing from it, so it is not a
//!   dependency yet; `PerSlice` will reintroduce it.

use std::path::{Path, PathBuf};

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};

pub mod bundle;
mod error;
mod image;
mod layer;

pub use error::Error;
pub use image::{ImageSpec, oci_arch, read_layer_digest};
pub use layer::Blob;

// The seam callers need in order to construct a composer, re-exported the
// way compose-slice and compose-fhs re-export theirs.
pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

/// How a closure or slice stack maps onto OCI layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciLayout {
    /// One OCI layer per slice. Layer hashes match the slice hashes.
    PerSlice,
    /// One merged layer for the whole closure.
    Merged,
}

/// What `finalize` writes at `output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OciArtifact {
    /// An OCI image-layout directory.
    #[default]
    ImageLayout,
    /// The merged layer as one gzip-compressed tar file: a WSL
    /// distribution. `spec` is unread, since WSL starts the tree itself.
    RootfsTarGz,
}

/// A reference to a target registry. Scaffold-level: a single string;
/// will grow into a structured (host, repo, tag, auth) value as
/// `push` is wired up.
#[derive(Debug, Clone)]
pub struct RegistryRef(pub String);

/// Handle to a composed OCI image.
#[derive(Debug)]
pub struct OciImage {
    /// The image-layout directory holding `oci-layout`, `index.json` and
    /// `blobs/sha256/`.
    pub path: PathBuf,
}

struct Seam<'r, 's> {
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
}

/// OCI composer. Drives the pipeline via the [`Composer`] trait.
pub struct OciComposer<'r, 's> {
    pub layout: OciLayout,
    pub registry_target: Option<RegistryRef>,
    /// How the image runs: architecture, entrypoint, environment, labels.
    /// Not derivable from a closure, so it is the caller's to set.
    pub spec: ImageSpec,
    pub artifact: OciArtifact,
    staging_dir: PathBuf,
    output: PathBuf,
    seam: Seam<'r, 's>,
}

/// Construct an OCI composer.
///
/// `staging_dir` is the tree payloads extract into and triggers run
/// against; `output` is the image-layout directory `finalize` writes.
/// Both are explicit because they are different kinds of thing -- one is
/// scratch, one is the artifact -- and deriving the second from the first
/// forces a caller who names the artifact (every descriptor does) to work
/// backwards to a staging path.
///
/// `output` must not be inside `staging_dir`: the layer tar is a tar of
/// the staging tree, so a layout nested in it would be an image
/// containing a partial copy of itself.
pub fn open_at<'r, 's>(
    staging_dir: &Path,
    output: &Path,
    layout: OciLayout,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<OciComposer<'r, 's>, Error> {
    if layout != OciLayout::Merged {
        return Err(Error::UnsupportedLayout(layout));
    }
    if resolved(output).starts_with(resolved(staging_dir)) {
        return Err(Error::OutputInsideStaging {
            output: output.into(),
            staging: staging_dir.into(),
        });
    }
    Ok(OciComposer {
        layout,
        registry_target: None,
        spec: ImageSpec::default(),
        artifact: OciArtifact::default(),
        staging_dir: staging_dir.to_path_buf(),
        output: output.to_path_buf(),
        seam: Seam { repo, store },
    })
}

/// `p` with symlinks and `..` resolved, whether or not it exists yet: the
/// deepest existing ancestor is canonicalized, the rest applied lexically.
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

/// Manual because the payload store is a trait object, which carries no
/// `Debug`.
impl std::fmt::Debug for OciComposer<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OciComposer")
            .field("layout", &self.layout)
            .field("registry_target", &self.registry_target)
            .field("spec", &self.spec)
            .field("artifact", &self.artifact)
            .field("staging_dir", &self.staging_dir)
            .field("output", &self.output)
            .finish()
    }
}

impl OciComposer<'_, '_> {
    /// The artifact `finalize` will write: an image-layout directory, or a
    /// rootfs tarball.
    pub fn output_path(&self) -> &Path {
        &self.output
    }
}

impl Composer for OciComposer<'_, '_> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        let seam = &self.seam;
        compose_core::extract_closure(closure, seam.repo, seam.store, &self.staging_dir)?;
        // Files alone are not packages. Without this the container's own `pkg`
        // sees an empty system: `list` shows nothing and `upgrade` has no
        // baseline. Recorded here, before the prebake pass, so the database is
        // inside the layer tar rather than beside it.
        compose_core::record_installed(&self.staging_dir, closure, seam.repo)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // Drops (sysusers.d, tmpfiles.d, preset, factory) ship as ordinary
        // files in package payloads and are already staged by write_files.
        // Realizing them is the prebake trigger phase's job -- the default
        // ruleset carries systemd-sysusers and systemd-tmpfiles rules that
        // fire on exactly those paths -- so there is nothing for this step
        // to do beyond leaving the declarations where the triggers will
        // find them. Same position compose-slice takes.
        Ok(())
    }

    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, compose_core::Error> {
        // OCI is offline; the caller passes Prebake. An Online request has
        // nothing to do against a staged tree.
        if mode != TriggerMode::Prebake {
            return Ok(TriggerResults::default());
        }
        let changed = layer::changed_paths(&self.staging_dir).map_err(Error::into_compose_core)?;
        Ok(compose_core::run_prebake_triggers(
            &self.staging_dir,
            &changed,
        ))
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        self.build().map_err(Error::into_compose_core)
    }
}

impl OciComposer<'_, '_> {
    fn build(&self) -> Result<CompositionOutput, Error> {
        if self.artifact == OciArtifact::RootfsTarGz {
            if let Some(parent) = self.output.parent() {
                std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
            }
            layer::write_rootfs_gz(&self.staging_dir, &self.output)?;
            return Ok(CompositionOutput {
                artifact: self.output.clone(),
                triggers: TriggerResults::default(),
            });
        }
        std::fs::create_dir_all(&self.output).map_err(|e| Error::io(&self.output, e))?;
        // A previous compose's blobs would otherwise survive as orphans.
        let blobs = self.output.join("blobs");
        match std::fs::remove_dir_all(&blobs) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::io(&blobs, e)),
            _ => {}
        }

        // Written beside the layout, then renamed into blobs/sha256/ under
        // its own digest: the layer cannot be named until it is hashed, and
        // it is hashed by the same pass that writes it.
        let staged_layer = self.output.join(".layer.tar.tmp");
        let blob = layer::write_layer(&self.staging_dir, &staged_layer)?;
        image::write_layout(&self.output, &staged_layer, &blob, &self.spec)?;

        Ok(CompositionOutput {
            artifact: self.output.clone(),
            triggers: TriggerResults::default(),
        })
    }
}

/// Write a composed [`OciImage`] to `dest` as a deterministic tar of its
/// image-layout directory -- the `oci-archive` transport.
pub fn write_image(image: &OciImage, dest: &Path) -> Result<(), Error> {
    layer::write_layer(&image.path, dest).map(|_| ())
}

/// Push a composed [`OciImage`] to a registry.
pub fn push(_image: &OciImage, _registry: &RegistryRef) -> Result<(), Error> {
    Err(Error::Unimplemented("push"))
}
