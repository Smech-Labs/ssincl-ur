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

/// The authorized key a committed seed cannot carry. See
/// [`Seed::substitute_ssh_key`].
pub const SSH_KEY_PLACEHOLDER: &str = "@SSH_AUTHORIZED_KEY@";

/// Where the guest reaches the repository server, which is a fact about the
/// network it was booted on and not about the seed: SLIRP puts the host at
/// `10.0.2.2`, libvirt's default network at `192.168.124.1`. See
/// [`Seed::substitute_repo_base_url`].
///
/// Trust anchors are deliberately *not* placeholders. An anchor is a pin: it
/// belongs in the committed document where it can be reviewed, and a repository
/// that rotates its root should fail loudly rather than have a fresh one
/// substituted in behind the operator.
pub const REPO_BASE_URL_PLACEHOLDER: &str = "@REPO_BASE_URL@";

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

    /// Load the documents for `layout` out of a composition's `seed/`
    /// directory.
    ///
    /// The directory is layout-neutral source, not a config drive: it holds
    /// both meta-data spellings, since NoCloud's is YAML and OpenStack's is
    /// JSON, and `write_iso` is what arranges them into the layout the guest
    /// expects. Every document is optional here; an empty result is caught at
    /// write time rather than guessed at.
    pub fn from_dir(dir: &Path, layout: Layout) -> Result<Seed, Error> {
        if !dir.is_dir() {
            return Err(Error::SeedMissing(dir.to_path_buf()));
        }
        let (meta, net) = match layout {
            Layout::NoCloud => ("meta-data", "network-config"),
            Layout::OpenStack => ("meta_data.json", "network_data.json"),
        };
        Ok(Seed {
            layout,
            meta_data: read_optional(&dir.join(meta))?,
            user_data: read_optional(&dir.join("user-data"))?,
            network_config: read_optional(&dir.join(net))?,
        })
    }

    /// Substitute [`SSH_KEY_PLACEHOLDER`] in every document with `pubkey`.
    ///
    /// The placeholder exists so one committed seed serves both the VM (your
    /// key) and the test (a keypair generated per run). Returns whether
    /// anything was replaced, because a caller that meant to inject a key and
    /// silently did not is a guest nobody can log into.
    pub fn substitute_ssh_key(&mut self, pubkey: &str) -> bool {
        self.substitute(SSH_KEY_PLACEHOLDER, pubkey)
    }

    /// Substitute [`REPO_BASE_URL_PLACEHOLDER`] with the base URL this guest
    /// can reach the repository server at, e.g. `http://10.0.2.2:8082`.
    ///
    /// Trailing slashes are trimmed so the seed can spell the rest of the path
    /// itself (`@REPO_BASE_URL@/Common`) without producing a double slash,
    /// which `pkg` would carry into every fetch.
    pub fn substitute_repo_base_url(&mut self, base: &str) -> bool {
        self.substitute(REPO_BASE_URL_PLACEHOLDER, base.trim_end_matches('/'))
    }

    /// Replace `placeholder` with `value` in every document, reporting whether
    /// it was there at all. Callers check: substituting into a seed that does
    /// not carry the placeholder means the seed and the caller have drifted,
    /// and the guest silently gets whatever the literal document said.
    fn substitute(&mut self, placeholder: &str, value: &str) -> bool {
        let mut hit = false;
        for body in [
            &mut self.meta_data,
            &mut self.user_data,
            &mut self.network_config,
        ]
        .into_iter()
        .flatten()
        {
            if body.contains(placeholder) {
                *body = body.replace(placeholder, value);
                hit = true;
            }
        }
        hit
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

/// Read a document that may legitimately not exist. Only `NotFound` is
/// absence: a permission error on a file that *is* there must surface, since
/// treating it as absent produces a seed that is quietly missing a document.
fn read_optional(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Seed {
            path: path.to_path_buf(),
            source,
        }),
    }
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

    /// The two meta-data spellings are not interchangeable: NoCloud's is YAML,
    /// OpenStack's is JSON, so one directory holds both and the layout picks.
    #[test]
    fn from_dir_takes_the_meta_data_spelling_the_layout_wants() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("user-data"), "#cloud-config\n").unwrap();
        std::fs::write(dir.path().join("meta-data"), "instance-id: yaml\n").unwrap();
        std::fs::write(dir.path().join("meta_data.json"), "{\"uuid\": \"json\"}\n").unwrap();

        let nc = Seed::from_dir(dir.path(), Layout::NoCloud).unwrap();
        assert_eq!(nc.meta_data.as_deref(), Some("instance-id: yaml\n"));
        let os = Seed::from_dir(dir.path(), Layout::OpenStack).unwrap();
        assert_eq!(os.meta_data.as_deref(), Some("{\"uuid\": \"json\"}\n"));
        assert_eq!(os.user_data.as_deref(), Some("#cloud-config\n"));
    }

    #[test]
    fn from_dir_tolerates_documents_that_are_not_there() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("user-data"), "#cloud-config\n").unwrap();
        let seed = Seed::from_dir(dir.path(), Layout::NoCloud).unwrap();
        assert!(seed.meta_data.is_none() && seed.network_config.is_none());
    }

    #[test]
    fn from_dir_reports_a_directory_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let err = Seed::from_dir(&dir.path().join("absent"), Layout::NoCloud).unwrap_err();
        assert!(matches!(err, Error::SeedMissing(_)), "got {err:?}");
    }

    #[test]
    fn substitute_ssh_key_replaces_every_occurrence_and_says_it_did() {
        let mut seed = Seed::nocloud()
            .user_data(format!("keys:\n  - {SSH_KEY_PLACEHOLDER}\n  - {SSH_KEY_PLACEHOLDER}\n"));
        assert!(seed.substitute_ssh_key("ssh-ed25519 AAAA test"));
        let doc = seed.user_data.unwrap();
        assert!(!doc.contains(SSH_KEY_PLACEHOLDER), "{doc}");
        assert_eq!(doc.matches("ssh-ed25519 AAAA test").count(), 2, "{doc}");
    }

    #[test]
    fn substitute_repo_base_url_trims_a_trailing_slash() {
        let mut seed = Seed::nocloud()
            .user_data(format!("url: \"{REPO_BASE_URL_PLACEHOLDER}/Common\"\n"));
        assert!(seed.substitute_repo_base_url("http://10.0.2.2:8082/"));
        // Not cosmetic: pkg carries the base URL into every metadata and blob
        // fetch, so a doubled slash is doubled in every request it makes.
        assert_eq!(
            seed.user_data.unwrap().trim(),
            "url: \"http://10.0.2.2:8082/Common\""
        );
    }

    #[test]
    fn substitute_repo_base_url_reports_when_there_was_no_placeholder() {
        let mut seed = Seed::nocloud().user_data("repos: []\n");
        assert!(!seed.substitute_repo_base_url("http://10.0.2.2:8082"));
    }

    /// A caller that meant to inject a key and silently did not produces a
    /// guest nobody can log into, so the miss has to be reportable.
    #[test]
    fn substitute_ssh_key_reports_when_there_was_no_placeholder() {
        let mut seed = Seed::nocloud().user_data("keys:\n  - ssh-ed25519 AAAA literal\n");
        assert!(!seed.substitute_ssh_key("ssh-ed25519 AAAA test"));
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
