//! Resolve locked crates into a topo-ordered graph and compute each crate's
//! ABI token. Dependencies come before dependents, so a crate's dependency
//! tokens are always known before its own is computed (the Merkle property).

use std::collections::BTreeMap;

use crate::error::Error;
use crate::lockfile::{CrateSource, DepRef, LockedCrate};
use crate::token::compute_token;

/// A crate resolved into the graph: identity, source, enabled features, the
/// graph indices of its direct dependencies, and its computed ABI token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCrate {
    pub name: String,
    pub version: String,
    pub source: CrateSource,
    pub checksum: Option<String>,
    pub features: Vec<String>,
    /// Indices into [`CrateGraph::crates`], one per direct dependency.
    pub dep_indices: Vec<usize>,
    pub token: String,
}

/// The whole build graph in topo order: `crates[i]`'s dependencies all appear
/// at indices `< i`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateGraph {
    pub crates: Vec<ResolvedCrate>,
}

/// Per-crate enabled features, keyed by crate name. v0 takes features as an
/// input (from a later `cargo metadata` integration); an absent entry means no
/// non-default features. Keyed by name because a lockfile rarely holds two
/// versions of one crate; a (name, version) key is the natural later refinement.
pub type FeatureMap = BTreeMap<String, Vec<String>>;

/// Build the topo-ordered, token-annotated graph from parsed locked crates.
pub fn resolve(
    locked: &[LockedCrate],
    rustc_version: &str,
    features: &FeatureMap,
) -> Result<CrateGraph, Error> {
    let index = build_index(locked)?;
    let order = topo_order(locked, &index)?;

    // Map original lockfile index -> position in the final topo order, so
    // dep_indices point into the reordered `crates` vec.
    let mut pos_of = vec![0usize; locked.len()];
    for (pos, &orig) in order.iter().enumerate() {
        pos_of[orig] = pos;
    }

    let mut crates: Vec<ResolvedCrate> = Vec::with_capacity(locked.len());
    for &orig in &order {
        let lc = &locked[orig];
        let dep_indices: Vec<usize> = resolve_deps(lc, &index)?
            .into_iter()
            .map(|orig_dep| pos_of[orig_dep])
            .collect();
        // Deps precede this crate in topo order, so their tokens are set.
        let dep_tokens: Vec<String> =
            dep_indices.iter().map(|&i| crates[i].token.clone()).collect();
        let feats = features.get(&lc.name).cloned().unwrap_or_default();
        let token = compute_token(
            rustc_version,
            &lc.name,
            &lc.version,
            lc.checksum.as_deref(),
            &feats,
            &dep_tokens,
        );
        crates.push(ResolvedCrate {
            name: lc.name.clone(),
            version: lc.version.clone(),
            source: lc.source.clone(),
            checksum: lc.checksum.clone(),
            features: feats,
            dep_indices,
            token,
        });
    }
    Ok(CrateGraph { crates })
}

/// Index locked crates by name and by (name, version) for dependency lookup.
struct Index {
    by_name: BTreeMap<String, Vec<usize>>,
    by_name_version: BTreeMap<(String, String), usize>,
}

fn build_index(locked: &[LockedCrate]) -> Result<Index, Error> {
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_name_version = BTreeMap::new();
    for (i, lc) in locked.iter().enumerate() {
        by_name.entry(lc.name.clone()).or_default().push(i);
        by_name_version.insert((lc.name.clone(), lc.version.clone()), i);
    }
    Ok(Index { by_name, by_name_version })
}

/// Resolve one crate's `deps` to original lockfile indices.
fn resolve_deps(lc: &LockedCrate, index: &Index) -> Result<Vec<usize>, Error> {
    lc.deps.iter().map(|d| resolve_one(&lc.name, d, index)).collect()
}

fn resolve_one(of: &str, d: &DepRef, index: &Index) -> Result<usize, Error> {
    if let Some(v) = &d.version {
        return index
            .by_name_version
            .get(&(d.name.clone(), v.clone()))
            .copied()
            .ok_or_else(|| Error::UnresolvedDependency {
                of: of.to_string(),
                dep: format!("{} {}", d.name, v),
            });
    }
    match index.by_name.get(&d.name).map(Vec::as_slice) {
        Some([only]) => Ok(*only),
        Some([]) | None => Err(Error::UnresolvedDependency {
            of: of.to_string(),
            dep: d.name.clone(),
        }),
        Some(_) => Err(Error::AmbiguousDependency {
            of: of.to_string(),
            dep: d.name.clone(),
        }),
    }
}

/// Depth-first topological order (deps first), detecting cycles.
fn topo_order(locked: &[LockedCrate], index: &Index) -> Result<Vec<usize>, Error> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Unseen,
        Active,
        Done,
    }
    let mut mark = vec![Mark::Unseen; locked.len()];
    let mut order = Vec::with_capacity(locked.len());
    // Iterative DFS to avoid blowing the stack on deep graphs.
    for start in 0..locked.len() {
        if mark[start] != Mark::Unseen {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        while let Some((node, child)) = stack.last().copied() {
            if child == 0 {
                mark[node] = Mark::Active;
            }
            let deps = resolve_deps(&locked[node], index)?;
            if child < deps.len() {
                *stack.last_mut().unwrap() = (node, child + 1);
                let next = deps[child];
                match mark[next] {
                    Mark::Unseen => stack.push((next, 0)),
                    Mark::Active => return Err(Error::Cycle(locked[next].name.clone())),
                    Mark::Done => {}
                }
            } else {
                mark[node] = Mark::Done;
                order.push(node);
                stack.pop();
            }
        }
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lockfile::parse;

    fn lock() -> Vec<LockedCrate> {
        parse(
            r#"
[[package]]
name = "tool"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cafe"
dependencies = ["serde_derive"]

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "beef"
"#,
        )
        .unwrap()
    }

    #[test]
    fn topo_puts_deps_before_dependents() {
        let g = resolve(&lock(), "1.90.0", &FeatureMap::new()).unwrap();
        let pos = |n: &str| g.crates.iter().position(|c| c.name == n).unwrap();
        assert!(pos("serde_derive") < pos("serde"));
        assert!(pos("serde") < pos("tool"));
    }

    #[test]
    fn dep_indices_point_at_the_right_crates() {
        let g = resolve(&lock(), "1.90.0", &FeatureMap::new()).unwrap();
        let tool = g.crates.iter().find(|c| c.name == "tool").unwrap();
        let dep = &g.crates[tool.dep_indices[0]];
        assert_eq!(dep.name, "serde");
    }

    #[test]
    fn leaf_bump_ripples_token_to_root() {
        let g1 = resolve(&lock(), "1.90.0", &FeatureMap::new()).unwrap();
        // Change serde_derive's checksum (a source bump) and re-resolve.
        let mut bumped = lock();
        bumped.iter_mut().find(|c| c.name == "serde_derive").unwrap().checksum =
            Some("d00d".into());
        let g2 = resolve(&bumped, "1.90.0", &FeatureMap::new()).unwrap();

        let tok = |g: &CrateGraph, n: &str| {
            g.crates.iter().find(|c| c.name == n).unwrap().token.clone()
        };
        assert_ne!(tok(&g1, "serde_derive"), tok(&g2, "serde_derive"));
        assert_ne!(tok(&g1, "serde"), tok(&g2, "serde"), "mid ripple");
        assert_ne!(tok(&g1, "tool"), tok(&g2, "tool"), "root ripple");
    }

    #[test]
    fn features_change_only_the_featured_crate_and_its_dependents() {
        let mut feats = FeatureMap::new();
        feats.insert("serde".into(), vec!["derive".into()]);
        let g1 = resolve(&lock(), "1.90.0", &FeatureMap::new()).unwrap();
        let g2 = resolve(&lock(), "1.90.0", &feats).unwrap();
        let tok = |g: &CrateGraph, n: &str| {
            g.crates.iter().find(|c| c.name == n).unwrap().token.clone()
        };
        assert_eq!(tok(&g1, "serde_derive"), tok(&g2, "serde_derive"), "leaf unaffected");
        assert_ne!(tok(&g1, "serde"), tok(&g2, "serde"), "featured crate changes");
        assert_ne!(tok(&g1, "tool"), tok(&g2, "tool"), "dependent ripples");
    }

    #[test]
    fn cycle_is_detected() {
        let locked = parse(
            r#"
[[package]]
name = "a"
version = "1"
source = "registry+https://x"
checksum = "1"
dependencies = ["b"]

[[package]]
name = "b"
version = "1"
source = "registry+https://x"
checksum = "2"
dependencies = ["a"]
"#,
        )
        .unwrap();
        let err = resolve(&locked, "1.90.0", &FeatureMap::new()).unwrap_err();
        assert!(matches!(err, Error::Cycle(_)), "got: {err:?}");
    }
}
