//! Cloud-config seed volumes: the iso9660 an instance reads at first boot to
//! learn who its administrator is.
//!
//! This is the host half of `instance-setup`. That program finds a seed by
//! filesystem label, mounts it read-only, and pours what it finds into systemd
//! credentials; nothing here provisions anything, it only writes the volume.
//! The two layouts and their document paths mirror `instance-setup`'s
//! `datasource.rs` exactly -- they are a wire format between two programs, so a
//! divergence here is a boot that silently provisions nothing.
//!
//! Reproducible by construction: both the volume timestamp and every file date
//! are pinned, so the same [`Seed`] produces a byte-identical image. Without
//! that a re-run changes the ISO, which makes "the seed changed" useless as a
//! signal when a boot behaves differently.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::Error;

pub(crate) const XORRISO_BIN: &str = "xorriso";

/// Pinned so a seed is byte-reproducible. ECMA-119 wants exactly 16 digits:
/// `YYYYMMDDhhmmsscc`.
const PINNED_DATE: &str = "2020010100000000";

/// Which seed layout to write. `instance-setup` distinguishes them by
/// filesystem label and looks for different document paths under each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Layout {
    /// NoCloud, label `cidata`. What local libvirt tooling emits.
    #[default]
    NoCloud,
    /// OpenStack config drive, label `config-2`.
    OpenStack,
}

impl Layout {
    /// The filesystem label the guest searches `/dev/disk/by-label` for.
    pub fn label(self) -> &'static str {
        match self {
            Layout::NoCloud => "cidata",
            Layout::OpenStack => "config-2",
        }
    }

    fn paths(self) -> DocumentPaths {
        match self {
            Layout::NoCloud => DocumentPaths {
                meta_data: "meta-data",
                user_data: "user-data",
                network_config: "network-config",
            },
            Layout::OpenStack => DocumentPaths {
                meta_data: "openstack/latest/meta_data.json",
                user_data: "openstack/latest/user_data",
                network_config: "openstack/latest/network_data.json",
            },
        }
    }
}

struct DocumentPaths {
    meta_data: &'static str,
    user_data: &'static str,
    network_config: &'static str,
}

/// The documents to put on a seed volume. Every one is optional: a drive
/// carrying only user-data is legitimate and common.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seed {
    pub layout: Layout,
    pub meta_data: Option<String>,
    pub user_data: Option<String>,
    pub network_config: Option<String>,
}

impl Seed {
    pub fn nocloud() -> Seed {
        Seed {
            layout: Layout::NoCloud,
            ..Seed::default()
        }
    }

    pub fn openstack() -> Seed {
        Seed {
            layout: Layout::OpenStack,
            ..Seed::default()
        }
    }

    pub fn meta_data(mut self, body: impl Into<String>) -> Seed {
        self.meta_data = Some(body.into());
        self
    }

    pub fn user_data(mut self, body: impl Into<String>) -> Seed {
        self.user_data = Some(body.into());
        self
    }

    pub fn network_config(mut self, body: impl Into<String>) -> Seed {
        self.network_config = Some(body.into());
        self
    }

    /// Every document this seed carries, as (path relative to the volume root,
    /// body) pairs.
    fn documents(&self) -> Vec<(&'static str, &str)> {
        let p = self.layout.paths();
        [
            (p.meta_data, self.meta_data.as_deref()),
            (p.user_data, self.user_data.as_deref()),
            (p.network_config, self.network_config.as_deref()),
        ]
        .into_iter()
        .filter_map(|(path, body)| body.map(|b| (path, b)))
        .collect()
    }

    /// Lay the documents out under `dir` as a plain directory tree.
    ///
    /// Useful on its own: `instance-setup --openstack-config-drive <dir>`
    /// reads an already-unpacked tree, so a guest-side failure can be
    /// reproduced on the host without a VM.
    pub fn write_tree(&self, dir: &Path) -> Result<(), Error> {
        for (rel, body) in self.documents() {
            let path = dir.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Seed {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            std::fs::write(&path, body).map_err(|source| Error::Seed { path, source })?;
        }
        Ok(())
    }

    /// Write the seed as an iso9660 image at `out`, labelled for the layout.
    ///
    /// Rock Ridge and Joliet are both on, matching what every cloud's tooling
    /// emits. An empty seed is refused rather than written: a labelled volume
    /// with no documents on it is indistinguishable at the guest from a seed
    /// whose contents were dropped, and that is the failure this harness
    /// exists to catch.
    pub fn write_iso(&self, out: &Path) -> Result<(), Error> {
        if self.documents().is_empty() {
            return Err(Error::SeedEmpty);
        }
        let staging = tempfile::tempdir().map_err(|source| Error::Setup {
            stage: "seed staging dir",
            source,
        })?;
        self.write_tree(staging.path())?;
        run_xorriso(&xorriso_argv(self.layout.label(), out, staging.path()))
    }
}

/// Split out from the spawn so the argv is testable without an ISO writer on
/// the machine.
///
/// The two date flags do not take the same shape: mkisofs emulation parses
/// `--modification-date` only in the joined `=` form and rejects it outright as
/// a separate word, while `--set_all_file_dates` takes its value as the next
/// argument. Both are needed -- the first pins the volume timestamp, the second
/// the per-file dates, and leaving either free makes the image differ run to
/// run.
fn xorriso_argv(label: &str, out: &Path, tree: &Path) -> Vec<PathBuf> {
    [
        "-as".to_string(),
        "mkisofs".to_string(),
        "-quiet".to_string(),
        "-V".to_string(),
        label.to_string(),
        "-J".to_string(),
        "-r".to_string(),
        format!("--modification-date={PINNED_DATE}"),
        "--set_all_file_dates".to_string(),
        PINNED_DATE.to_string(),
        "-o".to_string(),
    ]
    .iter()
    .map(PathBuf::from)
    .chain([out.to_path_buf(), tree.to_path_buf()])
    .collect()
}

fn run_xorriso(argv: &[PathBuf]) -> Result<(), Error> {
    let out = Command::new(XORRISO_BIN)
        .args(argv)
        .output()
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                Error::SeedToolMissing
            } else {
                Error::Exec {
                    binary: XORRISO_BIN.to_string(),
                    source,
                }
            }
        })?;
    if out.status.success() {
        return Ok(());
    }
    Err(Error::SeedIso {
        exit_code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_match_what_instance_setup_searches_for() {
        assert_eq!(Layout::NoCloud.label(), "cidata");
        assert_eq!(Layout::OpenStack.label(), "config-2");
    }

    #[test]
    fn nocloud_documents_sit_at_the_volume_root() {
        let seed = Seed::nocloud().meta_data("m").user_data("u").network_config("n");
        assert_eq!(
            seed.documents(),
            vec![("meta-data", "m"), ("user-data", "u"), ("network-config", "n")]
        );
    }

    #[test]
    fn openstack_documents_sit_under_openstack_latest() {
        let seed = Seed::openstack().meta_data("m").user_data("u").network_config("n");
        assert_eq!(
            seed.documents(),
            vec![
                ("openstack/latest/meta_data.json", "m"),
                ("openstack/latest/user_data", "u"),
                ("openstack/latest/network_data.json", "n"),
            ]
        );
    }

    #[test]
    fn absent_documents_are_not_written() {
        let seed = Seed::nocloud().user_data("u");
        assert_eq!(seed.documents(), vec![("user-data", "u")]);
    }

    #[test]
    fn write_tree_creates_intermediate_directories() {
        let dir = tempfile::tempdir().unwrap();
        Seed::openstack().user_data("#cloud-config\n").write_tree(dir.path()).unwrap();
        let body = std::fs::read_to_string(dir.path().join("openstack/latest/user_data")).unwrap();
        assert_eq!(body, "#cloud-config\n");
    }

    #[test]
    fn an_empty_seed_is_refused_rather_than_written() {
        let dir = tempfile::tempdir().unwrap();
        let err = Seed::nocloud().write_iso(&dir.path().join("seed.iso")).unwrap_err();
        assert!(matches!(err, Error::SeedEmpty), "got {err:?}");
    }

    /// Both dates, and each in the shape mkisofs emulation actually accepts:
    /// the volume date joined with `=`, the file dates as a separate word.
    #[test]
    fn argv_pins_both_dates_so_the_image_is_reproducible() {
        let argv = xorriso_argv("cidata", Path::new("/o.iso"), Path::new("/t"));
        let strs: Vec<String> = argv.iter().map(|p| p.display().to_string()).collect();
        assert!(
            strs.contains(&format!("--modification-date={PINNED_DATE}")),
            "{strs:?}"
        );
        let at = strs
            .iter()
            .position(|s| s == "--set_all_file_dates")
            .expect("--set_all_file_dates");
        assert_eq!(strs[at + 1], PINNED_DATE);
    }

    /// The reproducibility claim, checked against the real writer. Skips
    /// rather than fails where xorriso is absent, so a machine without an ISO
    /// writer still runs the rest of the suite.
    #[test]
    fn the_same_seed_writes_a_byte_identical_image() {
        if Command::new(XORRISO_BIN).arg("-version").output().is_err() {
            eprintln!("skip: no {XORRISO_BIN} on this machine");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let seed = Seed::nocloud()
            .meta_data("instance-id: iid-000\n")
            .user_data("#cloud-config\nhostname: repro\n");
        let (a, b) = (dir.path().join("a.iso"), dir.path().join("b.iso"));
        seed.write_iso(&a).unwrap();
        seed.write_iso(&b).unwrap();
        let (ba, bb) = (std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
        assert!(!ba.is_empty());
        assert_eq!(ba, bb, "two writes of one seed differ");
        // The label is what the guest searches by, so it has to survive the
        // writer -- mkisofs upper-cases volume identifiers in some modes.
        let text = String::from_utf8_lossy(&ba).to_lowercase();
        assert!(text.contains("cidata"), "no label on the volume");
    }

    #[test]
    fn argv_carries_the_label_rock_ridge_and_joliet() {
        let argv = xorriso_argv("config-2", Path::new("/o.iso"), Path::new("/t"));
        let strs: Vec<String> = argv.iter().map(|p| p.display().to_string()).collect();
        let v = strs.iter().position(|s| s == "-V").unwrap();
        assert_eq!(strs[v + 1], "config-2");
        assert!(strs.contains(&"-J".to_string()));
        assert!(strs.contains(&"-r".to_string()));
        assert_eq!(strs.last().unwrap(), "/t");
        assert_eq!(strs[strs.len() - 2], "/o.iso");
    }
}
