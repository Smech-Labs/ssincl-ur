//! PASETO verification-key resolution shared by the `*-api` review
//! binaries (cve-api, license-api, designer-api, malware-api,
//! upstream-resolver-api).
//!
//! Factored out of the binaries so every review surface resolves its key
//! identically. The key is a file in the deployment's keys dir; there is
//! no flag to point elsewhere. Installing or revoking trust material is a
//! filesystem act under whatever review the deployment imposes, never an
//! argument on a command line.

use std::path::{Path, PathBuf};

/// Seed filenames tried inside the keys dir, in order. `auth.seed` is what
/// `dispatch init` writes; `auth-dev.seed.hex` is the older `make init`
/// name, accepted so a tree provisioned that way still mints.
const SEED_CANDIDATES: [&str; 2] = ["auth.seed", "auth-dev.seed.hex"];

/// Resolve the PASETO *signing* seed from `keys_dir`.
///
/// The counterpart to [`resolve_verify_key`], for the one host that holds
/// the secret. It exists so minting never needs the seed on a command
/// line, where it would land in shell history and in `ps`.
pub fn resolve_signing_seed(keys_dir: &Path) -> Result<String, String> {
    let (seed, legacy) = resolve_signing_seed_quiet(keys_dir)?;
    Ok(warn_legacy(keys_dir, &SEED_CANDIDATES, seed, legacy))
}

/// [`resolve_signing_seed`] without the stderr warning: `Some(path)` names
/// the legacy file used, for a caller that owns the screen (dispatch-tui).
pub fn resolve_signing_seed_quiet(keys_dir: &Path) -> Result<(String, Option<PathBuf>), String> {
    first_existing(keys_dir, &SEED_CANDIDATES)?.ok_or_else(|| {
        format!(
            "no auth seed at {}/auth.seed -- run `dispatch init`",
            keys_dir.display()
        )
    })
}

/// Filenames tried inside the keys dir, in order. `auth.pub.hex` is what
/// `dispatch init` writes; the two `-dev`/`-verify` names are accepted so
/// a tree provisioned by the old `make init` still starts.
const CANDIDATES: [&str; 3] = ["auth.pub.hex", "auth-dev.pub.hex", "auth-verify.pub.hex"];

/// Resolve the PASETO verification key hex from `keys_dir`. `Err` carries
/// an operator-facing message naming where it looked; callers prefix it
/// with their binary name.
pub fn resolve_verify_key(keys_dir: &Path) -> Result<String, String> {
    let (key, legacy) = first_existing(keys_dir, &CANDIDATES)?.ok_or_else(|| {
        format!(
            "no verification key at {}/auth.pub.hex -- run `dispatch init`",
            keys_dir.display()
        )
    })?;
    Ok(warn_legacy(keys_dir, &CANDIDATES, key, legacy))
}

// Loud, so an accidentally deleted primary never quietly trusts a dev key.
fn warn_legacy(dir: &Path, names: &[&str], key: String, legacy: Option<PathBuf>) -> String {
    if let Some(path) = legacy {
        eprintln!(
            "warning: {} not found; using legacy key {}",
            dir.join(names[0]).display(),
            path.display()
        );
    }
    key
}

/// Only NotFound moves on, so a fault on a primary file never falls through to a legacy key.
fn first_existing(dir: &Path, names: &[&str]) -> Result<Option<(String, Option<PathBuf>)>, String> {
    for name in names {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(s) => {
                let t = s.trim();
                if t.is_empty() {
                    return Err(format!("{} is empty", path.display()));
                }
                let legacy = (*name != names[0]).then_some(path);
                return Ok(Some((t.to_string(), legacy)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(format!(
                    "cannot read {} -- it is owner-only by design; \
                     run this as the service account: sudo -u dispatch <cmd>",
                    path.display()
                ));
            }
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conventional_key_is_read_and_trimmed() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "  abc123\n").unwrap();
        assert_eq!(resolve_verify_key(tmp.path()).unwrap(), "abc123");
    }

    #[test]
    fn a_dev_provisioned_tree_still_starts() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), "cafe\n").unwrap();
        assert_eq!(resolve_verify_key(tmp.path()).unwrap(), "cafe");
    }

    #[test]
    fn prod_key_takes_precedence_over_dev() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "prod\n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), "dev\n").unwrap();
        assert_eq!(resolve_verify_key(tmp.path()).unwrap(), "prod");
    }

    #[test]
    fn missing_key_is_an_error_naming_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let err = resolve_verify_key(tmp.path()).unwrap_err();
        assert!(err.contains("no verification key"), "{err}");
        assert!(err.contains("dispatch init"), "{err}");
    }

    #[test]
    fn an_empty_key_file_is_not_a_key() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "   \n").unwrap();
        assert!(resolve_verify_key(tmp.path()).is_err());
    }

    fn unreadable(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::read(path).is_err()
    }

    #[test]
    fn a_blank_primary_key_does_not_fall_through_to_dev() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "  \n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), "dev\n").unwrap();
        let err = resolve_verify_key(tmp.path()).unwrap_err();
        assert!(err.contains("auth.pub.hex is empty"), "{err}");
    }

    #[test]
    fn an_unreadable_primary_key_does_not_fall_through_to_dev() {
        let tmp = tempfile::tempdir().unwrap();
        let primary = tmp.path().join("auth.pub.hex");
        std::fs::write(&primary, "prod\n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), "dev\n").unwrap();
        if !unreadable(&primary) {
            return;
        }
        let err = resolve_verify_key(tmp.path()).unwrap_err();
        assert!(err.contains("owner-only") && err.contains("auth.pub.hex"), "{err}");
    }

    #[test]
    fn a_directory_or_non_utf8_primary_key_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("auth.pub.hex")).unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), "dev\n").unwrap();
        let err = resolve_verify_key(tmp.path()).unwrap_err();
        assert!(err.contains("cannot read") && err.contains("auth.pub.hex"), "{err}");

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), [0xff, 0xfe, 0x00]).unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), "dev\n").unwrap();
        assert!(resolve_verify_key(tmp.path()).is_err());
    }

    #[test]
    fn signing_seed_is_read_and_trimmed() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.seed"), "\n  abcd \n").unwrap();
        assert_eq!(resolve_signing_seed(tmp.path()).unwrap(), "abcd");
    }

    #[test]
    fn signing_seed_prefers_auth_seed_over_dev() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.seed"), "prod\n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.seed.hex"), "dev\n").unwrap();
        assert_eq!(resolve_signing_seed(tmp.path()).unwrap(), "prod");
    }

    #[test]
    fn a_dev_seed_alone_still_mints() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth-dev.seed.hex"), "dev\n").unwrap();
        assert_eq!(resolve_signing_seed(tmp.path()).unwrap(), "dev");
    }

    #[test]
    fn the_quiet_seed_resolver_names_a_legacy_file_it_used() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth-dev.seed.hex"), "dev\n").unwrap();
        let (seed, legacy) = resolve_signing_seed_quiet(tmp.path()).unwrap();
        assert_eq!(seed, "dev");
        assert!(legacy.unwrap().ends_with("auth-dev.seed.hex"));
        std::fs::write(tmp.path().join("auth.seed"), "prod\n").unwrap();
        assert_eq!(resolve_signing_seed_quiet(tmp.path()).unwrap(), ("prod".to_string(), None));
    }

    #[test]
    fn missing_seed_is_an_error_naming_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let err = resolve_signing_seed(tmp.path()).unwrap_err();
        assert!(err.contains("no auth seed") && err.contains("dispatch init"), "{err}");
    }

    #[test]
    fn a_blank_seed_does_not_fall_through_to_dev() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.seed"), " \n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.seed.hex"), "dev\n").unwrap();
        let err = resolve_signing_seed(tmp.path()).unwrap_err();
        assert!(err.contains("auth.seed is empty"), "{err}");
    }

    #[test]
    fn an_unreadable_seed_names_the_service_account() {
        let tmp = tempfile::tempdir().unwrap();
        let seed = tmp.path().join("auth.seed");
        std::fs::write(&seed, "prod\n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.seed.hex"), "dev\n").unwrap();
        if !unreadable(&seed) {
            return;
        }
        let err = resolve_signing_seed(tmp.path()).unwrap_err();
        assert!(err.contains("owner-only") && err.contains("sudo -u dispatch"), "{err}");
    }
}
