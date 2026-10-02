//! Native Cargo feature resolution for a single crate.
//!
//! `cargo metadata` would resolve features from the whole locked graph, but it
//! needs network (or a vendored registry) and a `Cargo.lock` -- neither exists
//! in the hermetic `NetMode::None` crate build. So the enabled feature set is
//! computed here, at plan time, from the crate's own `[features]` table plus
//! the recipe's selection. This is the *intra-crate* feature closure: which of
//! THIS crate's `cfg(feature = "...")` gates are on, and which of ITS optional
//! dependencies a feature turns on. Cross-crate sub-feature propagation
//! (`serde/derive` forcing the staged serde package to carry `derive`) is NOT
//! modelled -- each dependency package is built with its own recipe's feature
//! selection (the feature-set-qualified-package question is deferred; see
//! docs/design/rust-packaging.md).

use std::collections::{BTreeMap, BTreeSet};

/// The outcome of expanding a feature selection over a crate's `[features]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFeatures {
    /// Enabled feature names -- the `--cfg feature="X"` set. Sorted.
    pub features: Vec<String>,
    /// Dependency KEYS (the `[dependencies]` table key, not the package name)
    /// of optional deps a feature turned on. These must be linked.
    pub enabled_deps: BTreeSet<String>,
}

/// Expand a feature selection to its transitive closure.
///
/// - `table`: the `[features]` map, feature -> its enables list. Values are
///   cargo feature-edge tokens: another feature, `dep:name` (enable optional
///   dep, no cfg), `name` (an optional dep enabled old-style, which also
///   defines a same-named cfg feature), `name/sub` (enable dep `name` and,
///   when optional, its same-named feature unless a `dep:name` hides it; the
///   `sub` itself is not passed on), `name?/sub` (weak: only feeds
///   `sub` to `name` if `name` is already on; inert for our linkage purposes).
/// - `optional_deps`: KEYS of the crate's optional dependencies.
/// - `requested`: features the recipe explicitly asked for.
/// - `default_features`: seed the `default` feature (when the crate declares
///   one). Cargo's default; a recipe sets `default_features = false` to opt out.
pub fn resolve_features(
    table: &BTreeMap<String, Vec<String>>,
    optional_deps: &BTreeSet<String>,
    requested: &[String],
    default_features: bool,
) -> ResolvedFeatures {
    let mut features: BTreeSet<String> = BTreeSet::new();
    let mut enabled_deps: BTreeSet<String> = BTreeSet::new();
    let mut work: Vec<String> = Vec::new();
    // A `dep:x` anywhere hides the implicit feature `x` (rust-lang/cargo#10788).
    let dep_hidden: BTreeSet<&str> =
        table.values().flatten().filter_map(|v| v.strip_prefix("dep:")).collect();

    // Seed `default` only when it is a real declared feature -- a crate with no
    // `[features]` table has no default, so we must not invent one.
    if default_features && table.contains_key("default") {
        work.push("default".to_string());
    }
    work.extend(requested.iter().cloned());

    while let Some(item) = work.pop() {
        // `dep:name` -- enable an optional dep, without defining a cfg feature.
        if let Some(dep) = item.strip_prefix("dep:") {
            enabled_deps.insert(dep.to_string());
            continue;
        }
        // `name/sub` / `name?/sub` -- a dependency's sub-feature.
        if let Some((lhs, _sub)) = item.split_once('/') {
            if let Some(_weak) = lhs.strip_suffix('?') {
                // Weak: only feeds `sub` to an already-enabled dep, and we do
                // not model cross-crate sub-features -- inert for linkage.
            } else if optional_deps.contains(lhs) {
                enabled_deps.insert(lhs.to_string());
                if table.contains_key(lhs) {
                    work.push(lhs.to_string());
                } else if !dep_hidden.contains(lhs) {
                    features.insert(lhs.to_string());
                }
            }
            continue;
        }
        // A plain token: a feature, or an optional dep enabled old-style.
        if let Some(edges) = table.get(&item) {
            if features.insert(item.clone()) {
                work.extend(edges.iter().cloned());
            }
        } else if optional_deps.contains(&item) {
            enabled_deps.insert(item.clone());
            features.insert(item);
        } else {
            // A feature the crate gates on but does not declare in `[features]`
            // (implicit); still emit the cfg so the gate resolves.
            features.insert(item);
        }
    }

    ResolvedFeatures { features: features.into_iter().collect(), enabled_deps }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, vs)| (k.to_string(), vs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }
    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn no_features_table_yields_nothing() {
        let r = resolve_features(&BTreeMap::new(), &BTreeSet::new(), &[], true);
        assert!(r.features.is_empty());
        assert!(r.enabled_deps.is_empty());
        // default_features must not invent a `default` cfg when undeclared.
        assert!(!r.features.contains(&"default".to_string()));
    }

    #[test]
    fn default_feature_expands_transitively() {
        let t = table(&[("default", &["std"]), ("std", &["alloc"]), ("alloc", &[])]);
        let r = resolve_features(&t, &BTreeSet::new(), &[], true);
        assert_eq!(r.features, vec!["alloc", "default", "std"]);
    }

    #[test]
    fn default_features_off_drops_the_default_chain() {
        let t = table(&[("default", &["std"]), ("std", &[])]);
        let r = resolve_features(&t, &BTreeSet::new(), &[], false);
        assert!(r.features.is_empty());
    }

    #[test]
    fn requested_feature_adds_on_top_of_default() {
        let t = table(&[("default", &["std"]), ("std", &[]), ("serde", &["dep:serde"])]);
        let r = resolve_features(&t, &set(&["serde"]), &["serde".to_string()], true);
        assert_eq!(r.features, vec!["default", "serde", "std"]);
        assert_eq!(r.enabled_deps, set(&["serde"]));
    }

    #[test]
    fn dep_prefix_enables_dep_without_a_cfg() {
        let t = table(&[("json", &["dep:serde_json"])]);
        let r = resolve_features(&t, &set(&["serde_json"]), &["json".to_string()], false);
        assert_eq!(r.features, vec!["json"]);
        assert_eq!(r.enabled_deps, set(&["serde_json"]));
    }

    #[test]
    fn old_style_optional_dep_is_both_a_feature_and_a_dep() {
        // `[features] foo = ["bar"]` where bar is an optional dep: enabling foo
        // enables the bar dep AND the (implicit) bar feature.
        let t = table(&[("foo", &["bar"])]);
        let r = resolve_features(&t, &set(&["bar"]), &["foo".to_string()], false);
        assert_eq!(r.features, vec!["bar", "foo"]);
        assert_eq!(r.enabled_deps, set(&["bar"]));
    }

    #[test]
    fn slash_form_enables_the_optional_dep_and_its_implicit_feature() {
        let t = table(&[("full", &["tokio/net"])]);
        let r = resolve_features(&t, &set(&["tokio"]), &["full".to_string()], false);
        assert_eq!(r.enabled_deps, set(&["tokio"]));
        assert_eq!(r.features, vec!["full", "tokio"]);
    }

    #[test]
    fn a_dep_colon_elsewhere_hides_the_implicit_feature() {
        let t = table(&[("full", &["tokio/net"]), ("rt", &["dep:tokio"])]);
        let r = resolve_features(&t, &set(&["tokio"]), &["full".to_string()], false);
        assert_eq!(r.enabled_deps, set(&["tokio"]));
        assert_eq!(r.features, vec!["full"]);
    }

    #[test]
    fn slash_form_activates_an_explicit_same_named_feature() {
        let t = table(&[("full", &["tokio/net"]), ("tokio", &["dep:tokio", "rt"]), ("rt", &[])]);
        let r = resolve_features(&t, &set(&["tokio"]), &["full".to_string()], false);
        assert_eq!(r.features, vec!["full", "rt", "tokio"]);
    }

    #[test]
    fn slash_form_on_a_required_dep_defines_no_feature() {
        let t = table(&[("full", &["tokio/net"])]);
        let r = resolve_features(&t, &BTreeSet::new(), &["full".to_string()], false);
        assert!(r.enabled_deps.is_empty());
        assert_eq!(r.features, vec!["full"]);
    }

    #[test]
    fn weak_slash_form_does_not_enable_the_dep() {
        let t = table(&[("f", &["serde?/derive"])]);
        let r = resolve_features(&t, &set(&["serde"]), &["f".to_string()], false);
        assert!(r.enabled_deps.is_empty(), "weak ref must not force-enable serde");
        assert_eq!(r.features, vec!["f"]);
    }

    #[test]
    fn cycles_terminate() {
        let t = table(&[("a", &["b"]), ("b", &["a"])]);
        let r = resolve_features(&t, &BTreeSet::new(), &["a".to_string()], false);
        assert_eq!(r.features, vec!["a", "b"]);
    }
}
