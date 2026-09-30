use std::collections::BTreeSet;

use pkg_format::Manifest;

use crate::Error;
use crate::cap::{AbiCap, classify_provides_caps};
use crate::types::RecipeName;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiDiff {
    pub recipe: RecipeName,
    pub old_version: String,
    pub new_version: String,
    /// The load-bearing trigger: ABI capabilities the previous build provided
    /// that the candidate no longer does. Spans every namespace the drift stack
    /// tracks -- a dropped soname (`libcrypt.so.1`) or a changed crate hash
    /// (`rustlib:sha2@<old>` gone because the crate rebuilt at a new token).
    pub caps_removed: Vec<AbiCap>,
    /// Not itself a trigger (additive changes are ABI-safe).
    pub caps_added: Vec<AbiCap>,
}

/// First-build case: `previous = None`. Result reports every
/// candidate capability as "added" and an empty removed set. Not an
/// ABI break (there was nothing to break compatibility with).
pub fn diff_abi(
    previous: Option<&Manifest>,
    candidate: &Manifest,
    recipe: RecipeName,
) -> Result<AbiDiff, Error> {
    if let Some(prev) = previous {
        let (c, p) = (&candidate.package, &prev.package);
        if (&p.name, &p.subpkg) != (&c.name, &c.subpkg) {
            return Err(Error::NameMismatch {
                candidate: format!("{}/{}", c.name, c.subpkg),
                previous: format!("{}/{}", p.name, p.subpkg),
            });
        }
    }
    let old_provides: BTreeSet<AbiCap> =
        previous.map(classify_provides_caps).unwrap_or_default();
    let new_provides: BTreeSet<AbiCap> = classify_provides_caps(candidate);

    let mut caps_removed: Vec<AbiCap> =
        old_provides.difference(&new_provides).cloned().collect();
    caps_removed.sort();
    let mut caps_added: Vec<AbiCap> =
        new_provides.difference(&old_provides).cloned().collect();
    caps_added.sort();

    Ok(AbiDiff {
        recipe,
        old_version: previous
            .map(|p| p.package.version.clone())
            .unwrap_or_default(),
        new_version: candidate.package.version.clone(),
        caps_removed,
        caps_added,
    })
}

/// Conservative trigger -- correctness invariant: never false when
/// an actual ABI break is present. Adding capabilities is not a trigger.
/// Removing one is, because any consumer of the removed capability
/// has lost its linker target (soname) or its exact-hash provider (rustlib).
pub fn is_abi_break(diff: &AbiDiff) -> bool {
    !diff.caps_removed.is_empty()
}
