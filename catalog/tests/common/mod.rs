//! Shared fixture builder for catalog integration tests.
//!
//! Each test constructs a `Fixture` (known-good catalog on a fresh
//! tempdir) and may mutate individual files to reach a specific
//! validation failure.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tempfile::TempDir;

pub struct Fixture {
    pub dir: TempDir,
    pub owner_pk: pkg_sign::PublicKey,
    pub owner_sk: pkg_sign::PrivateKey,
    pub catalog_toml: String,
    pub trust_root_bytes: Vec<u8>,
    pub trust_root_sha: String,
}

impl Fixture {
    /// Build a happy-path catalog with one stage repo, one release
    /// repo, one recipe registry, one image registry, and a signing
    /// section. Trust roots are self-verifying TUF root envelopes.
    pub fn build() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (owner_pk, owner_sk) = pkg_sign::generate();
        let fp = pkg_sign::encode_pubkey(&owner_pk);

        let root_bytes = signed_root_bytes(1);
        let root_sha = sha256_hex(&root_bytes);

        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).unwrap();
        fs::write(trust_dir.join("stage-bootstrap.root.json"), &root_bytes).unwrap();
        fs::write(trust_dir.join("release.root.json"), &root_bytes).unwrap();

        let catalog = format!(
            "[catalog]\n\
             name = \"ur-test\"\n\
             schema = 1\n\
             revision = 1\n\
             generated_at = \"2026-05-16T00:00:00Z\"\n\
             arches = [\"x86_64\"]\n\
             \n\
             [catalog.signing]\n\
             owner_key_fingerprint = \"ed25519:{fp}\"\n\
             \n\
             [[stage_repo]]\n\
             name = \"bootstrap\"\n\
             tuf_root_path = \"trust/stage-bootstrap.root.json\"\n\
             tuf_root_sha256 = \"{root_sha}\"\n\
             \n\
             [[release_repo]]\n\
             name = \"release\"\n\
             url = \"https://example.com/release\"\n\
             tuf_root_path = \"trust/release.root.json\"\n\
             tuf_root_sha256 = \"{root_sha}\"\n\
             \n\
             [[recipe_registry]]\n\
             name = \"bootstrap-recipes\"\n\
             git_url = \"https://example.com/recipes.git\"\n\
             ref = \"refs/heads/main\"\n\
             shape = \"local\"\n\
             publishes_to = \"bootstrap\"\n\
             stage_max = \"stage2\"\n\
             \n\
             [[image_registry]]\n\
             name = \"gnome\"\n\
             git_url = \"https://example.com/gnome.git\"\n\
             ref = \"refs/tags/v2026.05\"\n\
             shape = \"local\"\n\
             consumes = \"release@2026-05-15\"\n\
             \n\
             [signing]\n\
             farm_url = \"https://sign.example.com\"\n",
        );

        let mut fixture = Fixture {
            dir,
            owner_pk,
            owner_sk,
            catalog_toml: catalog,
            trust_root_bytes: root_bytes,
            trust_root_sha: root_sha,
        };
        fixture.write_catalog_and_resign();
        fixture
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn toml_path(&self) -> PathBuf {
        self.root().join("catalog.toml")
    }

    pub fn sig_path(&self) -> PathBuf {
        self.root().join("catalog.toml.sig")
    }

    /// Write the current `catalog_toml` to disk and re-sign with the
    /// fixture's owner key.
    pub fn write_catalog_and_resign(&mut self) {
        fs::write(self.toml_path(), self.catalog_toml.as_bytes()).unwrap();
        let sig = pkg_sign::sign_bytes(&self.owner_sk, self.catalog_toml.as_bytes());
        fs::write(self.sig_path(), sig.to_hex()).unwrap();
    }

    /// Overwrite `catalog.toml` with the supplied content and re-sign.
    pub fn replace_catalog(&mut self, content: String) {
        self.catalog_toml = content;
        self.write_catalog_and_resign();
    }

    /// Overwrite `catalog.toml` with raw bytes and sign them.
    pub fn replace_catalog_bytes(&self, content: &[u8]) {
        fs::write(self.toml_path(), content).unwrap();
        let sig = pkg_sign::sign_bytes(&self.owner_sk, content);
        fs::write(self.sig_path(), sig.to_hex()).unwrap();
    }

    /// Overwrite `catalog.toml` without re-signing. The existing
    /// signature will no longer verify against the new bytes.
    pub fn replace_catalog_no_resign(&self, content: &str) {
        fs::write(self.toml_path(), content.as_bytes()).unwrap();
    }

    /// Remove the signature file.
    pub fn remove_signature(&self) {
        fs::remove_file(self.sig_path()).unwrap();
    }

    /// Overwrite the signature file with arbitrary bytes.
    pub fn write_signature_raw(&self, content: &str) {
        fs::write(self.sig_path(), content).unwrap();
    }

    /// Sign catalog.toml with a different (untrusted) key.
    pub fn resign_with_other_key(&self) -> pkg_sign::PublicKey {
        let (other_pk, other_sk) = pkg_sign::generate();
        let sig = pkg_sign::sign_bytes(&other_sk, self.catalog_toml.as_bytes());
        fs::write(self.sig_path(), sig.to_hex()).unwrap();
        other_pk
    }

    /// Overwrite a trust-root file with new content. Caller must
    /// update the corresponding `tuf_root_sha256` separately (via
    /// `replace_catalog`) if they want the catalog to still validate.
    pub fn write_trust_root(&self, relative_path: &str, content: &[u8]) {
        let p = self.root().join(relative_path);
        fs::write(p, content).unwrap();
    }

    /// Swap the stage repo's trust-root bytes and repin its declared
    /// sha256, so a test lands on the TUF gate rather than the hash gate.
    pub fn repin_stage_trust_root(&mut self, bytes: &[u8]) {
        self.write_trust_root(STAGE_TRUST_PATH, bytes);
        let old = format!(
            "tuf_root_path = \"{STAGE_TRUST_PATH}\"\ntuf_root_sha256 = \"{}\"",
            self.trust_root_sha
        );
        let new = format!(
            "tuf_root_path = \"{STAGE_TRUST_PATH}\"\ntuf_root_sha256 = \"{}\"",
            sha256_hex(bytes)
        );
        let updated = self.catalog_toml.replace(&old, &new);
        assert_ne!(updated, self.catalog_toml, "test setup: stage sha not repinned");
        self.replace_catalog(updated);
    }

    pub fn remove_trust_root(&self, relative_path: &str) {
        let p = self.root().join(relative_path);
        fs::remove_file(p).unwrap();
    }
}

pub const STAGE_TRUST_PATH: &str = "trust/stage-bootstrap.root.json";

pub fn new_signer() -> pkg_tuf::Signer {
    let (_pk, sk) = pkg_sign::generate();
    pkg_tuf::Signer::new(sk).unwrap()
}

/// A Root body carrying `signer` as its sole root-role key, so the
/// envelope `signer` produces from it self-verifies at threshold 1.
pub fn root_body(version: u64, signer: &pkg_tuf::Signer) -> pkg_tuf::Root {
    let mut body = pkg_tuf::Root::new(version, "2030-01-01T00:00:00Z".into());
    pkg_tuf::enroll(&mut body, pkg_tuf::RoleName::Root, signer).unwrap();
    body
}

/// The on-disk shape every other TUF consumer in the workspace reads:
/// `{"signed": <root>, "signatures": [...]}`, self-verifying.
pub fn signed_root_bytes(version: u64) -> Vec<u8> {
    let signer = new_signer();
    let body = root_body(version, &signer);
    signer.sign_role(body).unwrap().to_json_bytes().unwrap()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
