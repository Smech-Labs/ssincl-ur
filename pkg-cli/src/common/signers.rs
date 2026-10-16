//! The signing keys a system already trusts: those that signed what it runs.

use std::collections::{BTreeMap, BTreeSet};

use pkg_sign::PublicKey;

use crate::cmd::{Ctx, Error};
use crate::common::offline_pins::PinsFile;

/// Every key that signed an installed package, as one flat set: the weaker
/// rule, for scratch that is only read (`pkg build`, `pkg provenance`).
/// What upgrades this system scopes keys by name with `installed_owners`.
/// No state directory is an empty set; a state that cannot be read is an
/// error, never "nothing installed".
pub fn installed_signers(ctx: &Ctx) -> Result<BTreeSet<String>, pkg_state::Error> {
    with_installed(ctx, |state| PinsFile::keys_of(state.list().map(|(_, m)| m)))
}

/// Each installed package name, keyed to the keys that signed it.
pub fn installed_owners(ctx: &Ctx) -> Result<BTreeMap<String, BTreeSet<String>>, pkg_state::Error> {
    with_installed(ctx, |state| PinsFile::owners_of(state.list().map(|(_, m)| m)))
}

fn with_installed<T>(ctx: &Ctx, f: impl FnOnce(&pkg_state::State) -> T) -> Result<T, pkg_state::Error> {
    pkg_state::open_readonly(&ctx.state_root).map(|state| f(&state))
}

/// What the installed state vouches for, or why it cannot say. With no other
/// key to fall back on, the cause is the refusal, so it is not misread as an
/// empty system; with one, it is a warning and only the given keys count.
pub fn learned<T: Default>(
    r: Result<T, pkg_state::Error>,
    other_keys: bool,
    err: fn(String) -> Error,
) -> Result<T, Error> {
    match r {
        Ok(v) => Ok(v),
        Err(e) if other_keys => {
            crate::common::progress::clear();
            eprintln!(
                "warning: cannot learn signing keys from the installed state ({e}); \
                 trusting only the keys given"
            );
            Ok(T::default())
        }
        Err(e) => Err(err(format!(
            "cannot learn a signing key from the installed state: {e}. Repair it, \
             or pass --trust-key <hex>"
        ))),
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

/// As [`decode_keys`], as the lowercase hex a manifest's `public_key`
/// carries, for callers that compare keys as strings.
pub fn canonical_keys<'a>(
    keys: impl IntoIterator<Item = &'a String>,
    err: fn(String) -> Error,
) -> Result<Vec<String>, Error> {
    Ok(decode_keys(keys, err)?.iter().map(pkg_sign::encode_pubkey).collect())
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

        std::fs::write(&f, "aa11\r\nbb22\r\n").unwrap();
        assert_eq!(read_key_file(&f).unwrap(), vec!["aa11", "bb22"], "CRLF line ends");

        // Text after a key without `#` is kept, so decoding names the line.
        std::fs::write(&f, "aa11 v1 key\n").unwrap();
        let keys = read_key_file(&f).unwrap();
        let e = decode_keys(&keys, Error::Build).unwrap_err().to_string();
        assert!(e.contains("trust key aa11 v1 key"), "{e}");
    }

    fn manifest(name: &str, key: &str) -> pkg_format::Manifest {
        pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: "lib".into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Default::default(),
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: Default::default(),
            license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: pkg_format::Signature {
                algorithm: "ed25519".into(),
                public_key: key.into(),
                value: "00".repeat(64),
            },
        }
    }

    fn signed(name: &str, key: &pkg_sign::PrivateKey) -> pkg_format::Manifest {
        let mut m = manifest(name, &pkg_sign::encode_pubkey(&key.public_key()));
        m.signature.value = pkg_sign::sign(key, &m).to_hex();
        m
    }

    // A manifest whose signature does not verify under its own key -- what a
    // path repo or --no-verify let in -- must not make its key a signer.
    #[test]
    fn each_installed_key_is_learned_with_the_names_it_signed() {
        let tmp = tempfile::tempdir().unwrap();
        let (ka, kb) = (pkg_sign::generate().1, pkg_sign::generate().1);
        let (a, b) = (pkg_sign::encode_pubkey(&ka.public_key()), pkg_sign::encode_pubkey(&kb.public_key()));
        let junk = "cc".repeat(32);
        let mut state = pkg_state::open(tmp.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(signed("glibc", &ka)).unwrap();
        tx.add(signed("hello", &kb)).unwrap();
        tx.add(manifest("planted", &junk)).unwrap();
        tx.commit().unwrap();
        drop(state);

        let ctx = Ctx::for_test(tmp.path());
        assert_eq!(installed_signers(&ctx).unwrap(), BTreeSet::from([a.clone(), b.clone()]));
        let owners = installed_owners(&ctx).unwrap();
        assert_eq!(owners[&a], BTreeSet::from(["glibc".to_string()]));
        assert_eq!(owners[&b], BTreeSet::from(["hello".to_string()]));
        assert!(!owners.contains_key(&junk));
    }

    /// A state that cannot be read is not an empty system: with no key given
    /// the cause is the refusal, and with one it only warns.
    #[test]
    fn an_unreadable_state_is_reported_not_read_as_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let bad = tmp.path().join("installed/glibc/lib");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(bad.join("manifest.toml"), "not a manifest").unwrap();
        let ctx = Ctx::for_test(tmp.path());

        let e = learned(installed_signers(&ctx), false, Error::Build).unwrap_err().to_string();
        assert!(e.contains("cannot learn a signing key") && e.contains("manifest.toml"), "{e}");
        assert!(!e.contains("no installed packages"), "{e}");
        assert!(learned(installed_owners(&ctx), true, Error::Offline).unwrap().is_empty());
    }

    #[test]
    fn no_state_trusts_nobody_and_a_bad_key_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::for_test(&tmp.path().join("absent"));
        assert!(installed_signers(&ctx).unwrap().is_empty());
        assert!(installed_owners(&ctx).unwrap().is_empty());
        let e = decode_keys(&["zz".to_string()], Error::Build).unwrap_err().to_string();
        assert!(e.contains("trust key zz"), "{e}");
    }
}
