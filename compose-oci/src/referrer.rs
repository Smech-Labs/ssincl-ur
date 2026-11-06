//! OCI 1.1 referrers in the image layout: an artifact manifest whose
//! `subject` is another manifest, listed in `index.json` with its
//! `artifactType`, so `oras discover` and scanners find it without a tag.

use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::Error;
use crate::image::{MEDIA_INDEX, MEDIA_MANIFEST, blob_path};
use crate::layer::Blob;

const MEDIA_EMPTY: &str = "application/vnd.oci.empty.v1+json";

#[derive(Debug, Serialize)]
struct Desc<'a> {
    #[serde(rename = "mediaType")]
    media_type: &'a str,
    digest: &'a str,
    size: u64,
}

#[derive(Debug, Serialize)]
struct ArtifactManifest<'a> {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: &'a str,
    #[serde(rename = "artifactType")]
    artifact_type: &'a str,
    config: Desc<'a>,
    layers: Vec<Desc<'a>>,
    subject: Desc<'a>,
}

/// The image manifest a layout's index names: the first entry that is a
/// manifest and not itself an artifact.
pub fn image_manifest(root: &Path) -> Result<Blob, Error> {
    let index = read_index(root)?;
    index["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["mediaType"] == MEDIA_MANIFEST && d.get("artifactType").is_none())
        .and_then(|d| Some(Blob { digest: d["digest"].as_str()?.to_string(), size: d["size"].as_u64()? }))
        .ok_or_else(|| Error::io(root, std::io::Error::other("index.json names no image manifest")))
}

/// Store `content` as the one layer of an artifact manifest whose subject is
/// `subject`, and list it in `index.json`. Returns the artifact manifest, so
/// a signature can refer to it in turn.
pub fn attach_referrer(
    root: &Path,
    subject: &Blob,
    artifact_type: &str,
    content_media_type: &str,
    content: &[u8],
) -> Result<Blob, Error> {
    let empty = put(root, b"{}")?;
    let layer = put(root, content)?;
    let manifest = ArtifactManifest {
        schema_version: 2,
        media_type: MEDIA_MANIFEST,
        artifact_type,
        config: Desc { media_type: MEDIA_EMPTY, digest: &empty.digest, size: empty.size },
        layers: vec![Desc { media_type: content_media_type, digest: &layer.digest, size: layer.size }],
        subject: Desc { media_type: MEDIA_MANIFEST, digest: &subject.digest, size: subject.size },
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|e| Error::json("referrer manifest", e))?;
    let blob = put(root, &bytes)?;

    let mut index = read_index(root)?;
    let manifests = index["manifests"]
        .as_array_mut()
        .ok_or_else(|| Error::io(root, std::io::Error::other("index.json has no manifests array")))?;
    // Recomposing the same image attaches the same bytes: list them once.
    if !manifests.iter().any(|d| d["digest"] == blob.digest.as_str()) {
        manifests.push(serde_json::json!({
            "mediaType": MEDIA_MANIFEST,
            "artifactType": artifact_type,
            "digest": blob.digest,
            "size": blob.size,
        }));
    }
    let path = root.join("index.json");
    let bytes = serde_json::to_vec(&index).map_err(|e| Error::json("image index", e))?;
    std::fs::write(&path, bytes).map_err(|e| Error::io(&path, e))?;
    Ok(blob)
}

fn read_index(root: &Path) -> Result<Value, Error> {
    let path = root.join("index.json");
    let bytes = std::fs::read(&path).map_err(|e| Error::io(&path, e))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| Error::json("image index", e))?;
    if v["mediaType"] != MEDIA_INDEX {
        return Err(Error::io(&path, std::io::Error::other("not an OCI image index")));
    }
    Ok(v)
}

fn put(root: &Path, bytes: &[u8]) -> Result<Blob, Error> {
    use sha2::{Digest, Sha256};
    let blob = Blob {
        digest: format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
        size: bytes.len() as u64,
    };
    let path = blob_path(root, &blob.digest)?;
    std::fs::write(&path, bytes).map_err(|e| Error::io(&path, e))?;
    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> (tempfile::TempDir, Blob) {
        let d = tempfile::tempdir().unwrap();
        let blobs = d.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let image = put(d.path(), br#"{"schemaVersion":2}"#).unwrap();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_INDEX,
            "manifests": [{ "mediaType": MEDIA_MANIFEST, "digest": image.digest, "size": image.size }],
        });
        std::fs::write(d.path().join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
        (d, image)
    }

    fn read(root: &Path, digest: &str) -> Value {
        serde_json::from_slice(&std::fs::read(blob_path(root, digest).unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn a_referrer_names_its_subject_and_is_listed_by_artifact_type() {
        let (d, image) = layout();
        assert_eq!(image_manifest(d.path()).unwrap(), image);
        let r = attach_referrer(d.path(), &image, "application/spdx+json", "application/spdx+json", b"{}x")
            .unwrap();
        let m = read(d.path(), &r.digest);
        assert_eq!(m["artifactType"], "application/spdx+json");
        assert_eq!(m["subject"]["digest"], image.digest.as_str());
        assert_eq!(m["config"]["mediaType"], MEDIA_EMPTY);
        assert_eq!(m["config"]["size"], 2);
        assert_eq!(m["layers"][0]["size"], 3);
        let index = read_index(d.path()).unwrap();
        assert_eq!(index["manifests"].as_array().unwrap().len(), 2);
        assert_eq!(index["manifests"][1]["artifactType"], "application/spdx+json");
        // The image is still the image: a referrer is never mistaken for it.
        assert_eq!(image_manifest(d.path()).unwrap(), image);
    }

    #[test]
    fn a_referrer_can_be_the_subject_of_another_and_reattaching_is_idempotent() {
        let (d, image) = layout();
        let sbom = attach_referrer(d.path(), &image, "a/b", "a/b", b"doc").unwrap();
        let sig = attach_referrer(d.path(), &sbom, "c/d", "c/d", b"env").unwrap();
        assert_eq!(read(d.path(), &sig.digest)["subject"]["digest"], sbom.digest.as_str());
        attach_referrer(d.path(), &image, "a/b", "a/b", b"doc").unwrap();
        assert_eq!(read_index(d.path()).unwrap()["manifests"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn a_layout_without_an_image_index_is_refused() {
        let d = tempfile::tempdir().unwrap();
        assert!(image_manifest(d.path()).is_err());
        std::fs::write(d.path().join("index.json"), br#"{"mediaType":"x"}"#).unwrap();
        assert!(image_manifest(d.path()).is_err());
    }
}
