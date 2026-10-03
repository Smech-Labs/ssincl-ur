//! The signing keys a system already trusts: those that signed what it runs.

use std::collections::{BTreeMap, BTreeSet};

use pkg_sign::PublicKey;

use crate::cmd::{Ctx, Error};
use crate::common::offline_pins::PinsFile;
use crate::common::verbose;

/// Every key that signed an installed package. Empty, not an error, on a
/// system with no readable state: the caller decides whether that is enough.
pub fn installed_signers(ctx: &Ctx) -> BTreeSet<String> {
    with_installed(ctx, |state| PinsFile::keys_of(state.list().map(|(_, m)| m)))
}

/// Each installed package name, keyed to the keys that signed it.
pub fn installed_owners(ctx: &Ctx) -> BTreeMap<String, BTreeSet<String>> {
    with_installed(ctx, |state| PinsFile::owners_of(state.list().map(|(_, m)| m)))
}

fn with_installed<T: Default>(ctx: &Ctx, f: impl FnOnce(&pkg_state::State) -> T) -> T {
    match pkg_state::open_readonly(&ctx.state_root) {
        Ok(state) => f(&state),
        Err(e) => {
            verbose::log(1, format!("trust: no installed state at {}: {e}", ctx.state_root.display()));
            T::default()
        }
    }
}

/// The keys a trust key file holds: one per line, blank lines and `#`
/// comments skipped. A rotated repo's file lists every key that still signs a
/// published package. A file with no key is refused, never read as "trust none".
pub fn read_key_file(path: &std::path::Path) -> Result<Vec<String>, Error> {
    let text = std::fs::read_to_string(path)
        .map_err(|source| Error::Io { path: path.to_path_buf(), source })?;
    let keys: Vec<String> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if keys.is_empty() {
        return Err(Error::InvalidArg(format!("{}: holds no key", path.display())));
    }
    Ok(keys)
}

/// Decode hex public keys, naming the one that is not a key.
pub fn decode_keys<'a>(
    keys: impl IntoIterator<Item = &'a String>,
    err: fn(String) -> Error,
) -> Result<Vec<PublicKey>, Error> {
    keys.into_iter()
        .map(|s| pkg_sign::decode_pubkey(s).map_err(|e| err(format!("trust key {s}: {e}"))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_holds_one_key_per_line_with_comments() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("Sandcastle-Base.keys");
        std::fs::write(
            &f,
            "# Sandcastle-Base manifest keys\n\naa11  # v1, until 2026-10-03\n  bb22\n#cc33 retired\ndd44\n",
        )
        .unwrap();
        assert_eq!(read_key_file(&f).unwrap(), vec!["aa11", "bb22", "dd44"]);

        std::fs::write(&f, "ee55").unwrap();
        assert_eq!(read_key_file(&f).unwrap(), vec!["ee55"], "a bare key with no newline");

        std::fs::write(&f, "# nothing here\n\n").unwrap();
        let e = read_key_file(&f).unwrap_err().to_string();
        assert!(e.contains("holds no key"), "{e}");

        let e = read_key_file(&tmp.path().join("absent")).unwrap_err().to_string();
        assert!(e.contains("absent"), "{e}");
    }

    #[test]
    fn no_state_trusts_nobody_and_a_bad_key_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx {
            state_root: tmp.path().join("absent"),
            repo_dir: tmp.path().to_path_buf(),
            payload_dir: tmp.path().to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: std::path::PathBuf::new(),
            pins_dir: std::path::PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: Default::default(),
            license: Default::default(),
            history: Default::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        };
        assert!(installed_signers(&ctx).is_empty());
        assert!(installed_owners(&ctx).is_empty());
        let e = decode_keys(&["zz".to_string()], Error::Build).unwrap_err().to_string();
        assert!(e.contains("trust key zz"), "{e}");
    }
}
