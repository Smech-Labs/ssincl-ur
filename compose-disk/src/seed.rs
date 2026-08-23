//! The NoCloud seed partition an image provisions itself from.
//!
//! A cloud instance gets its seed from the hypervisor as an attached config
//! drive. An image written to a USB stick and booted on bare metal has no
//! hypervisor to attach one, so the seed has to travel inside the image.
//!
//! It cannot travel in the root filesystem. instance-setup writes what it
//! reads into `/run/credstore`, a tmpfs recreated empty on every boot, so
//! there is nothing a compose-time run could leave behind -- unlike
//! `boot-manager --offline`, whose output lands on the ESP and persists. What
//! it consumes is a *block device found by filesystem label*, which means the
//! seed has to be its own partition.
//!
//! Being a separate partition is also what lets an operator revise it: plug
//! the stick into any machine and `cidata` mounts as its own volume with
//! `user-data` sitting at the top of it.

use std::path::Path;

use crate::error::Error;
use crate::gpt::{self, GptLayout};

/// The label instance-setup looks for under `/dev/disk/by-label` to recognise
/// a NoCloud seed. FAT stores it upper-cased and instance-setup compares
/// case-insensitively, so the spelling here is the documented lower-case one.
pub const NOCLOUD_LABEL: &str = "cidata";

/// A comfortable seed: the documents are a few KiB, and the slack leaves room
/// for an operator to drop an ssh key or a longer user-data in later without
/// repartitioning.
pub const DEFAULT_SEED_BYTES: u64 = 16 * 1024 * 1024;

/// The NoCloud documents to write onto the seed partition.
///
/// Every field is optional in the format, and instance-setup treats a seed
/// carrying only `user_data` as legitimate. `meta_data` is written anyway when
/// supplied because it is where the instance id lives, and an instance id is
/// what a first-boot guard would key on.
#[derive(Debug, Clone, Default)]
pub struct SeedSpec {
    pub bytes: u64,
    pub label: String,
    pub meta_data: Option<String>,
    pub user_data: Option<String>,
    pub network_config: Option<String>,
}

impl SeedSpec {
    /// A NoCloud seed of the default size carrying `user_data`.
    pub fn nocloud(user_data: impl Into<String>) -> SeedSpec {
        SeedSpec {
            bytes: DEFAULT_SEED_BYTES,
            label: NOCLOUD_LABEL.to_string(),
            meta_data: None,
            user_data: Some(user_data.into()),
            network_config: None,
        }
    }

    /// The documents as (filename on the seed, content) pairs, in the order
    /// they are written. Absent documents are omitted rather than written
    /// empty: instance-setup distinguishes "no document" from "empty
    /// document", and an empty `user-data` is a parse error, not a no-op.
    pub fn documents(&self) -> Vec<(&'static str, &str)> {
        let mut v = Vec::new();
        if let Some(s) = &self.meta_data {
            v.push(("meta-data", s.as_str()));
        }
        if let Some(s) = &self.user_data {
            v.push(("user-data", s.as_str()));
        }
        if let Some(s) = &self.network_config {
            v.push(("network-config", s.as_str()));
        }
        v
    }
}

/// Format the seed partition and write the documents onto it.
///
/// `work` is a scratch directory to stage each document in, because mtools
/// copies from a file rather than from a stream.
pub fn write_seed(
    raw: &Path,
    layout: &GptLayout,
    work: &Path,
    spec: &SeedSpec,
) -> Result<(), Error> {
    gpt::format_seed(raw, layout, &spec.label)?;
    std::fs::create_dir_all(work).map_err(|e| Error::io(work, e))?;
    for (name, body) in spec.documents() {
        let staged = work.join(name);
        std::fs::write(&staged, body).map_err(|e| Error::io(&staged, e))?;
        gpt::seed_copy(raw, layout, &staged, name)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nocloud_defaults_to_the_label_instance_setup_looks_for() {
        let s = SeedSpec::nocloud("#cloud-config\n");
        assert_eq!(s.label, "cidata");
        assert_eq!(s.bytes, DEFAULT_SEED_BYTES);
    }

    #[test]
    fn documents_are_written_in_nocloud_order() {
        let s = SeedSpec {
            bytes: DEFAULT_SEED_BYTES,
            label: NOCLOUD_LABEL.into(),
            meta_data: Some("instance-id: live\n".into()),
            user_data: Some("#cloud-config\n".into()),
            network_config: Some("version: 2\n".into()),
        };
        let names: Vec<_> = s.documents().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["meta-data", "user-data", "network-config"]);
    }

    #[test]
    fn absent_documents_are_omitted_not_written_empty() {
        let s = SeedSpec::nocloud("#cloud-config\n");
        let names: Vec<_> = s.documents().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["user-data"]);
    }

    #[test]
    fn default_seed_size_clears_the_layout_minimum() {
        assert!(DEFAULT_SEED_BYTES >= GptLayout::MIN_SEED_BYTES);
    }
}
