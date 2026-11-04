//! The OCI image-layout directory: `oci-layout`, `index.json` and
//! `blobs/sha256/`, JSON emitted compact from structs and without `created`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::Error;
use crate::layer::{Blob, Layer};

pub(crate) const MEDIA_LAYER_TAR_ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
pub(crate) const MEDIA_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub(crate) const MEDIA_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub(crate) const MEDIA_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub(crate) const LAYOUT_VERSION: &str = "1.0.0";

/// How the image is run: the per-image knobs no closure can supply.
#[derive(Debug, Clone)]
pub struct ImageSpec {
    /// OCI's vocabulary (`amd64`), not uname's; see [`oci_arch`].
    pub architecture: String,
    pub os: String,
    pub env: Vec<String>,
    pub cmd: Vec<String>,
    pub labels: BTreeMap<String, String>,
    /// The `org.opencontainers.image.ref.name` annotation: the image's tag.
    pub ref_name: String,
}

impl Default for ImageSpec {
    fn default() -> Self {
        ImageSpec {
            architecture: "amd64".into(),
            os: "linux".into(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            cmd: vec!["/bin/bash".into()],
            labels: BTreeMap::new(),
            ref_name: "latest".into(),
        }
    }
}

/// Map a uname machine name onto OCI's `architecture` vocabulary.
pub fn oci_arch(machine: &str) -> &str {
    match machine {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        other => other,
    }
}

#[derive(Debug, Serialize)]
struct Descriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<Platform>,
}

impl Descriptor {
    fn new(media_type: &str, blob: &Blob) -> Descriptor {
        Descriptor {
            media_type: media_type.to_string(),
            digest: blob.digest.clone(),
            size: blob.size,
            annotations: None,
            platform: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct Platform {
    architecture: String,
    os: String,
}

#[derive(Debug, Serialize)]
struct LayoutMarker {
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

#[derive(Debug, Serialize)]
struct ImageIndex {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    manifests: Vec<Descriptor>,
}

#[derive(Debug, Serialize)]
struct ImageManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Debug, Serialize)]
struct ImageConfig {
    architecture: String,
    os: String,
    config: RuntimeConfig,
    rootfs: RootFs,
}

/// The capitalized field names are the spec's, inherited from Docker.
#[derive(Debug, Serialize)]
struct RuntimeConfig {
    #[serde(rename = "Env")]
    env: Vec<String>,
    #[serde(rename = "Cmd")]
    cmd: Vec<String>,
    #[serde(rename = "Labels", skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
struct RootFs {
    #[serde(rename = "type")]
    kind: String,
    /// Digests of the uncompressed layer tars.
    diff_ids: Vec<String>,
}

/// Write the image layout at `root`, moving `layer_tmp` into the blob
/// store, and return the manifest's digest.
pub fn write_layout(
    root: &Path,
    layer_tmp: &Path,
    layer: &Layer,
    spec: &ImageSpec,
) -> Result<String, Error> {
    let blobs = root.join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs).map_err(|e| Error::io(&blobs, e))?;

    let layer_dest = blobs.join(hex_of(&layer.blob.digest)?);
    std::fs::rename(layer_tmp, &layer_dest).map_err(|e| Error::io(&layer_dest, e))?;

    let config = ImageConfig {
        architecture: spec.architecture.clone(),
        os: spec.os.clone(),
        config: RuntimeConfig {
            env: spec.env.clone(),
            cmd: spec.cmd.clone(),
            labels: spec.labels.clone(),
        },
        rootfs: RootFs {
            kind: "layers".into(),
            diff_ids: vec![layer.diff_id.clone()],
        },
    };
    let config_blob = put_json(&blobs, &config, "image config")?;

    let manifest = ImageManifest {
        schema_version: 2,
        media_type: MEDIA_MANIFEST.into(),
        config: Descriptor::new(MEDIA_CONFIG, &config_blob),
        layers: vec![Descriptor::new(MEDIA_LAYER_TAR_ZSTD, &layer.blob)],
    };
    let manifest_blob = put_json(&blobs, &manifest, "image manifest")?;

    let mut manifest_desc = Descriptor::new(MEDIA_MANIFEST, &manifest_blob);
    manifest_desc.annotations = Some(BTreeMap::from([(
        "org.opencontainers.image.ref.name".to_string(),
        spec.ref_name.clone(),
    )]));
    manifest_desc.platform = Some(Platform {
        architecture: spec.architecture.clone(),
        os: spec.os.clone(),
    });

    let index = ImageIndex {
        schema_version: 2,
        media_type: MEDIA_INDEX.into(),
        manifests: vec![manifest_desc],
    };
    write_json(&root.join("index.json"), &index, "image index")?;

    let marker = LayoutMarker {
        image_layout_version: LAYOUT_VERSION.into(),
    };
    write_json(&root.join("oci-layout"), &marker, "oci-layout marker")?;

    Ok(manifest_blob.digest)
}

/// Serialize `value` into the blob store under its own digest.
fn put_json<T: Serialize>(blobs: &Path, value: &T, what: &'static str) -> Result<Blob, Error> {
    let bytes = serde_json::to_vec(value).map_err(|e| Error::json(what, e))?;
    let blob = blob_of(&bytes);
    let dest = blobs.join(hex_of(&blob.digest)?);
    std::fs::write(&dest, &bytes).map_err(|e| Error::io(&dest, e))?;
    Ok(blob)
}

fn write_json<T: Serialize>(path: &Path, value: &T, what: &'static str) -> Result<(), Error> {
    let bytes = serde_json::to_vec(value).map_err(|e| Error::json(what, e))?;
    std::fs::write(path, &bytes).map_err(|e| Error::io(path, e))
}

fn blob_of(bytes: &[u8]) -> Blob {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    Blob {
        digest: format!("sha256:{}", hex::encode(h.finalize())),
        size: bytes.len() as u64,
    }
}

/// Blob filenames are the bare hex, the algorithm being the directory.
fn hex_of(digest: &str) -> Result<&str, Error> {
    match digest.strip_prefix("sha256:") {
        Some(h) if h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => {
            Ok(h)
        }
        _ => Err(Error::BadDigest {
            digest: digest.into(),
        }),
    }
}

/// Where the blob for `digest` lives under an image-layout `root`.
pub(crate) fn blob_path(root: &Path, digest: &str) -> Result<PathBuf, Error> {
    Ok(root.join("blobs").join("sha256").join(hex_of(digest)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oci_arch_translates_uname_names_and_passes_through_unknowns() {
        assert_eq!(oci_arch("x86_64"), "amd64");
        assert_eq!(oci_arch("aarch64"), "arm64");
        assert_eq!(oci_arch("riscv64"), "riscv64");
    }

    #[test]
    fn hex_of_strips_the_algorithm_prefix_of_a_well_formed_digest() {
        let hex = "ab".repeat(32);
        assert_eq!(hex_of(&format!("sha256:{hex}")).unwrap(), hex);
    }

    #[test]
    fn hex_of_refuses_anything_but_sha256_and_64_lowercase_hex() {
        let hex = "ab".repeat(32);
        for bad in [
            hex.clone(),
            "sha256:../../../../etc/shadow".to_string(),
            "sha256:/etc/shadow".to_string(),
            format!("sha256:{}", hex.to_uppercase()),
            format!("sha256:{}", &hex[..63]),
            format!("sha256:{hex}0"),
            format!("sha512:{hex}"),
            format!("sha256:{}/..", &hex[..61]),
        ] {
            assert!(
                matches!(hex_of(&bad), Err(Error::BadDigest { .. })),
                "{bad:?} was accepted"
            );
        }
    }

    #[test]
    fn blob_of_matches_the_known_sha256_of_its_bytes() {
        let b = blob_of(b"abc");
        assert_eq!(
            b.digest,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(b.size, 3);
    }

    fn staged_layer(root: &Path) -> (std::path::PathBuf, Layer) {
        let tmp = root.join(".layer.tmp");
        std::fs::write(&tmp, b"layer").unwrap();
        let blob = blob_of(b"layer");
        let layer = Layer {
            diff_id: blob.digest.clone(),
            blob,
        };
        (tmp, layer)
    }

    fn io_path(err: Error) -> std::path::PathBuf {
        match err {
            Error::Io { path, .. } => path,
            other => panic!("not an io error: {other}"),
        }
    }

    #[test]
    fn write_layout_names_the_path_it_could_not_write() {
        let d = tempfile::tempdir().unwrap();
        let (tmp, layer) = staged_layer(d.path());
        let spec = ImageSpec::default();

        let blocked = d.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("blobs"), b"").unwrap();
        let err = write_layout(&blocked, &tmp, &layer, &spec).unwrap_err();
        assert!(io_path(err).ends_with("blobs/sha256"));

        let gone = d.path().join("gone");
        let err = write_layout(&gone, &d.path().join("missing"), &layer, &spec).unwrap_err();
        assert!(io_path(err).starts_with(gone.join("blobs/sha256")));

        let no_index = d.path().join("no-index");
        std::fs::create_dir_all(no_index.join("index.json")).unwrap();
        let err = write_layout(&no_index, &tmp, &layer, &spec).unwrap_err();
        assert_eq!(io_path(err), no_index.join("index.json"));

        let (tmp, layer) = staged_layer(d.path());
        let no_marker = d.path().join("no-marker");
        std::fs::create_dir_all(no_marker.join("oci-layout")).unwrap();
        let err = write_layout(&no_marker, &tmp, &layer, &spec).unwrap_err();
        assert_eq!(io_path(err), no_marker.join("oci-layout"));
    }

    #[test]
    fn write_layout_refuses_a_layer_with_a_malformed_digest() {
        let d = tempfile::tempdir().unwrap();
        let (tmp, mut layer) = staged_layer(d.path());
        layer.blob.digest = "sha256:../escape".into();
        let err = write_layout(d.path(), &tmp, &layer, &ImageSpec::default()).unwrap_err();
        assert!(matches!(err, Error::BadDigest { .. }), "got {err}");
        assert!(tmp.exists(), "the staged layer moved under a bad name");
    }
}

/// Read the single layer digest back out of a written image layout.
pub fn read_layer_digest(root: &Path) -> Result<String, Error> {
    let index: IndexDoc = read_json(&root.join("index.json"), "image index")?;
    let manifest_desc = index
        .manifests
        .first()
        .ok_or_else(|| Error::io(root, std::io::Error::other("index.json lists no manifest")))?;
    let manifest: ManifestDoc =
        read_json(&blob_path(root, &manifest_desc.digest)?, "image manifest")?;
    let layer = manifest
        .layers
        .first()
        .ok_or_else(|| Error::io(root, std::io::Error::other("manifest lists no layer")))?;
    hex_of(&layer.digest)?;
    Ok(layer.digest.clone())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &'static str) -> Result<T, Error> {
    let bytes = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    serde_json::from_slice(&bytes).map_err(|e| Error::json(what, e))
}

#[derive(serde::Deserialize)]
struct IndexDoc {
    manifests: Vec<DescriptorDoc>,
}

#[derive(serde::Deserialize)]
struct ManifestDoc {
    layers: Vec<DescriptorDoc>,
}

#[derive(serde::Deserialize)]
struct DescriptorDoc {
    digest: String,
}
