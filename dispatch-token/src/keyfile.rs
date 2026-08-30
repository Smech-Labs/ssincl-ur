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

/// Filenames tried inside the keys dir, in order. `auth.pub.hex` is what
/// `dispatch init` writes; the two `-dev`/`-verify` names are accepted so
/// a tree provisioned by the old `make init` still starts.
const CANDIDATES: [&str; 3] = ["auth.pub.hex", "auth-dev.pub.hex", "auth-verify.pub.hex"];

/// Resolve the PASETO verification key hex from `keys_dir`. `Err` carries
/// an operator-facing message naming where it looked; callers prefix it
/// with their binary name.
pub fn resolve_verify_key(keys_dir: &Path) -> Result<String, String> {
    CANDIDATES
        .iter()
        .map(|n| keys_dir.join(n))
        .find_map(|p: PathBuf| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "no verification key at {}/auth.pub.hex -- run `dispatch init`",
                keys_dir.display()
            )
        })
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
}
