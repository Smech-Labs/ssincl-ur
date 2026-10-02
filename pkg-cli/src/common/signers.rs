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
