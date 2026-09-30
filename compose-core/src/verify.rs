use pkg_format::Manifest;
use pkg_resolve::{RepoIndex, Selected};
use pkg_sign::PublicKey;

use crate::Error;

/// Removals are not verified: composition only needs trusted bytes for the
/// input side.
pub(crate) fn verify_install_side(
    closure: &pkg_resolve::Closure,
    repo: &RepoIndex,
    trusted_keys: &[PublicKey],
) -> Result<(), Error> {
    for sel in install_side(closure) {
        verify_one(sel, repo, trusted_keys)?;
    }
    Ok(())
}

pub(crate) fn install_side(closure: &pkg_resolve::Closure) -> impl Iterator<Item = &Selected> {
    closure
        .install
        .iter()
        .chain(closure.upgrade.iter().map(|(_, new)| new))
}

fn verify_one(
    sel: &Selected,
    repo: &RepoIndex,
    trusted_keys: &[PublicKey],
) -> Result<(), Error> {
    let manifest = repo_manifest(repo, sel).ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
    let pubkey = decode_trusted_key(sel, manifest, trusted_keys)?;
    let sig = pkg_sign::Signature::from_hex(&manifest.signature.value)
        .map_err(|source| Error::SignatureInvalid { selected: sel.clone(), source })?;
    pkg_sign::verify(&pubkey, manifest, &sig)
        .map_err(|source| Error::SignatureInvalid { selected: sel.clone(), source })?;
    Ok(())
}

fn decode_trusted_key(
    sel: &Selected,
    manifest: &Manifest,
    trusted_keys: &[PublicKey],
) -> Result<PublicKey, Error> {
    let manifest_key = pkg_sign::decode_pubkey(&manifest.signature.public_key)
        .map_err(|source| Error::SignatureInvalid { selected: sel.clone(), source })?;
    if trusted_keys.iter().any(|k| k == &manifest_key) {
        Ok(manifest_key)
    } else {
        Err(Error::SignatureUntrusted(sel.clone()))
    }
}

pub(crate) fn repo_manifest<'a>(repo: &'a RepoIndex, sel: &Selected) -> Option<&'a Manifest> {
    repo.exact(sel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_resolve::Closure;

    fn names(closure: &Closure) -> Vec<String> {
        install_side(closure)
            .map(|s| format!("{}-{}", s.id.name, s.version))
            .collect()
    }

    #[test]
    fn the_install_side_is_installs_plus_the_new_side_of_upgrades() {
        let closure = Closure {
            install: vec![sel("a", "1")],
            remove: vec![sel("gone", "1")],
            upgrade: vec![(sel("b", "1"), sel("b", "2"))],
        };
        assert_eq!(names(&closure), vec!["a-1".to_string(), "b-2".to_string()]);
    }

    #[test]
    fn the_install_side_excludes_removals_and_superseded_versions() {
        let closure = Closure {
            install: vec![],
            remove: vec![sel("gone", "1")],
            upgrade: vec![(sel("b", "1"), sel("b", "2"))],
        };
        let got = names(&closure);
        assert!(!got.contains(&"gone-1".to_string()), "{got:?}");
        assert!(!got.contains(&"b-1".to_string()), "{got:?}");
    }

    fn sel(name: &str, version: &str) -> Selected {
        Selected::new(pkg_resolve::PackageId::new(name, "bin"), version, 1, "")
    }
}
