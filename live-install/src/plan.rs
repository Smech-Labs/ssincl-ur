//! Turning four answers into one command.
//!
//! The GUI runs what this returns and streams its output; it composes no
//! argv of its own, so the command an install actually issues is covered by
//! tests rather than by a screenshot.

use std::path::{Path, PathBuf};

use crate::seed;
use crate::state::Identity;
use crate::Error;

/// `pkg`, as the medium ships it.
pub const PKG: &str = "/usr/bin/pkg";
/// The privilege seam. Every privileged call goes through it.
pub const PKEXEC: &str = "/usr/bin/pkexec";

/// A staged install: the descriptor to compose and the seed beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub descriptor: PathBuf,
    pub seed_dir: PathBuf,
}

/// Write the seed documents and a copy of the profile's descriptor that
/// points at them.
///
/// The descriptor ships read-only in the package and its `[seed] path` names
/// a directory beside itself, so an install that must write a seed cannot
/// use the shipped file in place. Copying and repointing is the whole of the
/// change: nothing else in the descriptor is rewritten, because everything
/// else in it is the reviewed part.
pub fn stage(
    composition: &Path,
    identity: &Identity,
    work: &Path,
) -> Result<Staged, Error> {
    let hash = seed::hash_password(&identity.password)?;
    let seed_dir = work.join("seed");
    std::fs::create_dir_all(&seed_dir).map_err(|e| Error::io(&seed_dir, e))?;

    let user_data = seed::user_data(&identity.hostname, &identity.user, &hash)?;
    let meta_data = seed::meta_data(&identity.hostname)?;
    write(&seed_dir.join("user-data"), &user_data)?;
    write(&seed_dir.join("meta-data"), &meta_data)?;

    let text = std::fs::read_to_string(composition).map_err(|e| Error::io(composition, e))?;
    let descriptor = work.join("composition.toml");
    write(&descriptor, &repoint_seed(&text, &seed_dir)?)?;
    Ok(Staged {
        descriptor,
        seed_dir,
    })
}

fn write(path: &Path, body: &str) -> Result<(), Error> {
    std::fs::write(path, body).map_err(|e| Error::io(path, e))
}

/// Set `[seed].path` to `dir`, leaving every other key as written.
///
/// A descriptor with no `[seed]` table at all is an error rather than an
/// addition: the installed system needs a seed to have an account, and a
/// profile whose descriptor forgot one should fail in the installer rather
/// than boot to a machine nobody can log in to.
pub fn repoint_seed(text: &str, dir: &Path) -> Result<String, Error> {
    let mut doc: toml::Value = text
        .parse()
        .map_err(|e| Error::Profile(format!("composition.toml: {e}")))?;
    let seed = doc
        .get_mut("seed")
        .and_then(|v| v.as_table_mut())
        .ok_or_else(|| Error::Profile("composition.toml has no [seed] table".into()))?;
    seed.insert(
        "path".into(),
        toml::Value::String(dir.display().to_string()),
    );
    toml::to_string_pretty(&doc).map_err(|e| Error::Profile(e.to_string()))
}

/// The argv the install runs, privilege included.
///
/// `-vvv` is the progress indicator: pkg-cli's per-item waterfall on stderr,
/// which the window scrolls. Nothing parses it.
pub fn install_command(staged: &Staged, target: &Path) -> Vec<String> {
    vec![
        PKEXEC.into(),
        PKG.into(),
        "-vvv".into(),
        "compose".into(),
        "--composition".into(),
        staged.descriptor.display().to_string(),
        "--target".into(),
        target.display().to_string(),
    ]
}

/// The argv that resolves a profile's closure without touching anything.
///
/// One call, two answers: whether every repo in the chain is reachable, and
/// how large the install is. Both are needed before a disk is even listed.
pub fn dry_run_command(composition: &Path) -> Vec<String> {
    vec![
        PKG.into(),
        "compose".into(),
        "--composition".into(),
        composition.display().to_string(),
        "--dry-run".into(),
        "--json".into(),
    ]
}

/// The installed size a dry run reports, from its JSON.
pub fn floor_from_dry_run(json: &str) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    for key in ["installed_bytes", "install_bytes", "bytes", "size"] {
        if let Some(n) = v.get(key).and_then(|n| n.as_u64()) {
            return Some(n);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESCRIPTOR: &str = r#"
[composition]
name = "installed-desktop"
type = "disk"

[packages]
needed = ["+sys", "+gnome"]

[seed]
layout = "nocloud"
label = "cidata"
path = "seed"
"#;

    fn identity() -> Identity {
        Identity {
            hostname: "ur-box".into(),
            user: "sofar".into(),
            password: "hunter2".into(),
            confirm: "hunter2".into(),
        }
    }

    #[test]
    fn staging_writes_both_seed_documents_and_a_repointed_descriptor() {
        let w = tempfile::tempdir().unwrap();
        let src = w.path().join("shipped.toml");
        std::fs::write(&src, DESCRIPTOR).unwrap();
        let out = tempfile::tempdir().unwrap();

        let staged = stage(&src, &identity(), out.path()).unwrap();
        let ud = std::fs::read_to_string(staged.seed_dir.join("user-data")).unwrap();
        assert!(ud.contains("- name: sofar"));
        assert!(!ud.contains("hunter2"), "plaintext reached the seed");
        assert!(std::fs::read_to_string(staged.seed_dir.join("meta-data"))
            .unwrap()
            .contains("ur-box"));

        let doc = std::fs::read_to_string(&staged.descriptor).unwrap();
        assert!(doc.contains(&staged.seed_dir.display().to_string()));
        assert!(doc.contains("installed-desktop"), "the rest was rewritten");
        assert!(doc.contains("+gnome"), "the package list was rewritten");
    }

    /// The shipped descriptor is read-only and its seed path is relative to
    /// itself; an install that wrote there would fail, or worse, succeed on a
    /// writable build tree and fail only on the real medium.
    #[test]
    fn the_shipped_descriptor_is_not_modified() {
        let w = tempfile::tempdir().unwrap();
        let src = w.path().join("shipped.toml");
        std::fs::write(&src, DESCRIPTOR).unwrap();
        let out = tempfile::tempdir().unwrap();
        stage(&src, &identity(), out.path()).unwrap();
        assert_eq!(std::fs::read_to_string(&src).unwrap(), DESCRIPTOR);
    }

    #[test]
    fn a_descriptor_with_no_seed_table_is_refused() {
        let e = repoint_seed("[composition]\nname = \"x\"\n", Path::new("/tmp/s"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("[seed]"), "{e}");
    }

    #[test]
    fn a_bad_identity_fails_before_anything_is_written() {
        let w = tempfile::tempdir().unwrap();
        let src = w.path().join("shipped.toml");
        std::fs::write(&src, DESCRIPTOR).unwrap();
        let out = tempfile::tempdir().unwrap();
        let bad = Identity {
            user: "bad name".into(),
            ..identity()
        };
        assert!(stage(&src, &bad, out.path()).is_err());
        assert!(!out.path().join("composition.toml").exists());
    }

    #[test]
    fn the_install_command_is_privileged_and_verbose() {
        let staged = Staged {
            descriptor: PathBuf::from("/run/install/composition.toml"),
            seed_dir: PathBuf::from("/run/install/seed"),
        };
        let argv = install_command(&staged, Path::new("/dev/nvme0n1"));
        assert_eq!(argv[0], PKEXEC);
        assert_eq!(argv[1], PKG);
        assert!(argv.contains(&"-vvv".to_string()));
        assert!(argv.contains(&"--target".to_string()));
        assert!(argv.contains(&"/dev/nvme0n1".to_string()));
    }

    /// The dry run must not be privileged and must not name a target: it is
    /// the one step that runs before the person has committed to a disk.
    #[test]
    fn the_dry_run_is_unprivileged_and_names_no_disk() {
        let argv = dry_run_command(Path::new("/usr/share/live-install/desktop.toml"));
        assert_eq!(argv[0], PKG);
        assert!(!argv.contains(&PKEXEC.to_string()));
        assert!(!argv.iter().any(|a| a == "--target"));
        assert!(argv.contains(&"--dry-run".to_string()));
    }

    #[test]
    fn the_floor_is_read_from_the_dry_runs_json() {
        assert_eq!(
            floor_from_dry_run(r#"{"installed_bytes": 6442450944}"#),
            Some(6442450944)
        );
        assert_eq!(floor_from_dry_run("{}"), None);
        assert_eq!(floor_from_dry_run("not json"), None);
    }
}
