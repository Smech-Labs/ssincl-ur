//! PASETO verification-key resolution shared by the `*-api` review
//! binaries (cve-api, license-api, designer-api, upstream-resolver-api).
//!
//! Factored out of the binaries so the precedence (explicit hex ->
//! explicit file -> conventional `<data-dir>/keys/*`) is tested once and
//! every review surface resolves its key identically.

use std::path::{Path, PathBuf};

/// Resolve the PASETO verification key hex. Precedence: `explicit_hex`,
/// then `explicit_file`, then `<data-dir>/keys/auth.pub.hex`,
/// `auth-dev.pub.hex`, `auth-verify.pub.hex` (prod before dev). `Err`
/// carries an operator-facing message naming where it looked; callers
/// prefix it with their binary name.
pub fn resolve_verify_key(
    data_dir: &Path,
    explicit_hex: Option<String>,
    explicit_file: Option<&str>,
) -> Result<String, String> {
    if let Some(k) = explicit_hex {
        return Ok(k);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(f) = explicit_file {
        candidates.push(PathBuf::from(f));
    }
    let keys = data_dir.join("keys");
    candidates.push(keys.join("auth.pub.hex"));
    candidates.push(keys.join("auth-dev.pub.hex"));
    candidates.push(keys.join("auth-verify.pub.hex"));

    candidates
        .iter()
        .find_map(|p| {
            std::fs::read_to_string(p)
                .ok()
                .map(|s| s.trim().to_string())
        })
        .ok_or_else(|| {
            format!(
                "no verification key: pass --auth-verify-key-hex / \
                 --auth-verify-key-file, or place one at {}/auth.pub.hex \
                 (or auth-dev.pub.hex)",
                keys.display()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_hex_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let r = resolve_verify_key(tmp.path(), Some("deadbeef".into()), None).unwrap();
        assert_eq!(r, "deadbeef");
    }

    #[test]
    fn explicit_file_is_read_and_trimmed() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("k.hex");
        std::fs::write(&f, "  abc123\n").unwrap();
        let r = resolve_verify_key(tmp.path(), None, Some(f.to_str().unwrap())).unwrap();
        assert_eq!(r, "abc123");
    }

    #[test]
    fn conventional_dev_key_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let keys = tmp.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("auth-dev.pub.hex"), "cafe\n").unwrap();
        let r = resolve_verify_key(tmp.path(), None, None).unwrap();
        assert_eq!(r, "cafe");
    }

    #[test]
    fn prod_key_takes_precedence_over_dev() {
        let tmp = tempfile::tempdir().unwrap();
        let keys = tmp.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("auth.pub.hex"), "prod\n").unwrap();
        std::fs::write(keys.join("auth-dev.pub.hex"), "dev\n").unwrap();
        assert_eq!(resolve_verify_key(tmp.path(), None, None).unwrap(), "prod");
    }

    #[test]
    fn missing_key_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let err = resolve_verify_key(tmp.path(), None, None).unwrap_err();
        assert!(err.contains("no verification key"));
    }
}
