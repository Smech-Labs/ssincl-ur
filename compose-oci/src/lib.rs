#![forbid(unsafe_code)]

//! OCI image composition backend: a closure as an OCI image layout or a
//! WSL rootfs tarball. Spec: `docs/components/compose-oci.md`.

use std::path::{Path, PathBuf};

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};

pub mod bundle;
mod error;
mod image;
mod layer;

pub use error::Error;
pub use image::{ImageSpec, oci_arch, read_layer_digest};
pub use layer::Blob;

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
    /// The merged layer as one gzip tar: a WSL distribution; `spec` is unread.
    RootfsTarGz,
}

/// A target registry; a placeholder until `push` exists.
#[derive(Debug, Clone)]
pub struct RegistryRef(pub String);

/// Handle to a composed OCI image.
#[derive(Debug)]
pub struct OciImage {
    /// The image-layout directory.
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
    /// How the image runs: architecture, command, environment, labels.
    pub spec: ImageSpec,
    pub artifact: OciArtifact,
    staging_dir: PathBuf,
    output: PathBuf,
    seam: Seam<'r, 's>,
}

/// Construct an OCI composer that stages into `staging_dir` and writes the
/// artifact at `output`, which must not lie inside `staging_dir`.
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

/// `p` with its deepest existing ancestor canonicalized and the rest applied lexically.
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

/// Manual because the payload store is a trait object without `Debug`.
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
    /// The artifact `finalize` will write.
    pub fn output_path(&self) -> &Path {
        &self.output
    }
}

impl Composer for OciComposer<'_, '_> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        let seam = &self.seam;
        compose_core::extract_closure(closure, seam.repo, seam.store, &self.staging_dir)?;
        // Before prebake, so the package database is inside the layer.
        compose_core::record_installed(&self.staging_dir, closure, seam.repo)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // Drops are staged payload files; the prebake triggers realize them.
        Ok(())
    }

    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, compose_core::Error> {
        // Offline backend: Online has nothing to do against a staged tree.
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

        // Renamed into blobs/sha256/ once the writing pass has hashed it.
        let staged_layer = self.output.join(".layer.tar.tmp");
        let blob = layer::write_layer(&self.staging_dir, &staged_layer)?;
        image::write_layout(&self.output, &staged_layer, &blob, &self.spec)?;

        Ok(CompositionOutput {
            artifact: self.output.clone(),
            triggers: TriggerResults::default(),
        })
    }
}

/// Write an [`OciImage`] to `dest` as a deterministic tar (`oci-archive`).
pub fn write_image(image: &OciImage, dest: &Path) -> Result<(), Error> {
    layer::write_layer(&image.path, dest).map(|_| ())
}

/// Push a composed [`OciImage`] to a registry.
pub fn push(_image: &OciImage, _registry: &RegistryRef) -> Result<(), Error> {
    Err(Error::Unimplemented("push"))
}
