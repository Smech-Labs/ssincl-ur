use std::collections::BTreeSet;

use pkg_format::Manifest;

use crate::Error;
use crate::soname::{Soname, classify_provides};
use crate::types::RecipeName;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiDiff {
    pub recipe: RecipeName,
    pub old_version: String,
    pub new_version: String,
    /// This is the load-bearing trigger field.
    pub sonames_removed: Vec<Soname>,
    /// Not itself a trigger (additive changes are ABI-safe).
    pub sonames_added: Vec<Soname>,
    /// True when the recipe declared `[abi] force_rebuild_consumers
    /// = true` for this build. Treated as an "every consumer is
    /// affected" trigger regardless of soname state.
    pub force_rebuild_consumers: bool,
}

/// `force_rebuild_consumers` is the recipe-declared override; it
/// is recorded on the diff and consulted by [`is_abi_break`].
///
/// First-build case: `previous = None`. Result reports every
/// candidate soname as "added" and an empty removed set. Not an
/// ABI break (there was nothing to break compatibility with).
pub fn diff_abi(
    previous: Option<&Manifest>,
    candidate: &Manifest,
    recipe: RecipeName,
    force_rebuild_consumers: bool,
) -> Result<AbiDiff, Error> {
    if let Some(prev) = previous {
        if prev.package.name != candidate.package.name {
            return Err(Error::NameMismatch {
                candidate: candidate.package.name.clone(),
                previous: prev.package.name.clone(),
            });
        }
    }
    let old_provides: BTreeSet<Soname> = previous
        .map(classify_provides)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let new_provides: BTreeSet<Soname> =
        classify_provides(candidate).into_iter().collect();

    let mut sonames_removed: Vec<Soname> =
        old_provides.difference(&new_provides).cloned().collect();
    sonames_removed.sort();
    let mut sonames_added: Vec<Soname> =
        new_provides.difference(&old_provides).cloned().collect();
    sonames_added.sort();

    Ok(AbiDiff {
        recipe,
        old_version: previous
            .map(|p| p.package.version.clone())
            .unwrap_or_default(),
        new_version: candidate.package.version.clone(),
        sonames_removed,
        sonames_added,
        force_rebuild_consumers,
    })
}

/// Conservative trigger -- correctness invariant: never false when
/// an actual ABI break is present. Adding sonames is not a trigger.
/// Removing sonames is, because any consumer of the removed soname
/// has lost its linker target.
pub fn is_abi_break(diff: &AbiDiff) -> bool {
    !diff.sonames_removed.is_empty() || diff.force_rebuild_consumers
}
