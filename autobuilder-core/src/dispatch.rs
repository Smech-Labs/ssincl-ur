use std::collections::BTreeSet;
use std::path::Path;

use pkg_build::{BuildPlan, Command};

use crate::error::Error;
use crate::probe::{BuildEnv, Probe};

/// One probe's build plan, paired with the probe name that produced
/// it. The name is the dispatcher's stable identifier for error
/// surfaces ("probes {a} and {b} both claim path X").
#[derive(Debug, Clone)]
pub struct ProbePlan {
    pub probe: String,
    pub plan: BuildPlan,
    /// The rendered package-check command, if this probe declares one
    /// and the recipe leaves `[check].enabled` on. NOT part of
    /// `plan.phases`: the worker runs it as a separate non-fatal stage
    /// after the reproducibility gate (docs/design/package-testing.md).
    pub check_command: Option<Command>,
}

/// Filter a probe set to those whose `applies()` returns true.
///
/// Iteration order over `probes` is preserved. Probe names are
/// checked for collisions before any `applies()` call -- two probes
/// sharing the same `name()` is a programmer error caught up front,
/// not at overlap-check time.
pub fn detect_applying<'a>(
    probes: &'a [Box<dyn Probe>],
    source_tree: &Path,
) -> Result<Vec<&'a dyn Probe>, Error> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for p in probes {
        let n = p.name();
        if !seen.insert(n) {
            return Err(Error::ProbeDuplicateName { name: n.to_string() });
        }
    }
    Ok(probes
        .iter()
        .filter(|p| p.applies(source_tree))
        .map(|p| p.as_ref())
        .collect())
}

/// Drop probes whose `name()` matches an entry in `disabled`.
///
/// Order of survivors matches the input. A name in `disabled` that
/// matches no probe in `applying` is silently ignored -- overrides may
/// legitimately list probes that don't apply to this source tree, and
/// erroring on every such mention would couple recipes to the exact
/// probe set the runner happens to ship.
///
/// Disabling every applying probe leaves the pipeline with nothing to
/// build; downstream stages surface that as an empty result rather than
/// a typed error. Recipe authors who reach this state have asked for
/// it; the caller can decide how loud to be about it.
pub fn filter_disabled<'a>(
    applying: Vec<&'a dyn Probe>,
    disabled: &BTreeSet<String>,
) -> Vec<&'a dyn Probe> {
    applying
        .into_iter()
        .filter(|p| !disabled.contains(p.name()))
        .collect()
}

/// The probe that builds a crate's executable half. `applies()` is
/// source-only, so it claims any tree that produces a binary -- including a
/// lib+bin crate's source. For the `crate_type = "lib"` rustlib sibling recipe
/// that binary belongs to the separate `<name>/bin` recipe, not here.
const BIN_PROBE: &str = "cargo";

/// Drop the binary-building probe when this recipe is the `crate_type = "lib"`
/// rustlib sibling of a lib+bin crate. Both the cargo and rustcrate probes
/// apply to such a source (it has a `[[bin]]`); `[rust] crate_type = "lib"`
/// routes rustcrate to the library, but nothing else stopped cargo from also
/// applying and outranking it under precedence -- building the wrong artifact.
/// `is_lib` is `recipe.rust.crate_type == Some(Lib)`; a no-op otherwise.
pub fn filter_lib_recipe(applying: Vec<&dyn Probe>, is_lib: bool) -> Vec<&dyn Probe> {
    if !is_lib {
        return applying;
    }
    applying.into_iter().filter(|p| p.name() != BIN_PROBE).collect()
}

/// Force the named probe into `applying`, pulling it from the full
/// probe set if `applies()` (or `filter_disabled`) left it out.
///
/// The `[build] makefile` opt-in: a recipe that supplies a custom
/// makefile wants the make probe to run even on a tree whose in-tree
/// build-system markers (`configure`, `CMakeLists.txt`, ...) make the
/// make probe back off. The forced probe is appended last, so an
/// already-applying entry keeps its position; selection downstream is
/// driven by `preferred`, not input order, when this is in play.
/// A name with no matching probe in the full set is a no-op.
pub fn force_applying<'a>(
    mut applying: Vec<&'a dyn Probe>,
    probes: &'a [Box<dyn Probe>],
    name: &str,
) -> Vec<&'a dyn Probe> {
    if applying.iter().any(|p| p.name() == name) {
        return applying;
    }
    if let Some(p) = probes.iter().find(|p| p.name() == name) {
        applying.push(p.as_ref());
    }
    applying
}

/// Pick the single winning probe under best-probe-wins.
///
/// `order` is the global precedence (highest first), from
/// [`crate::ProbePolicy::probe_order`]. The winner is the applying probe
/// with the lowest index in `order`; an applying probe absent from
/// `order` ranks last, ties broken by input position, so selection is
/// total and deterministic even for a partial order (tests). In
/// production the order is complete, so every applying probe is ranked.
///
/// `preferred` (a recipe's `[probes].preferred`) forces a winner: if set
/// and that probe applies, it wins regardless of precedence. If set but
/// the named probe is *not* in `applying` (it doesn't apply, or was
/// disabled), that is a hard error -- silently falling back to precedence
/// would defeat the operator's point, which is usually to dodge a
/// green-but-wrong default.
///
/// Returns `None` only when `applying` is empty.
pub fn select_winner<'a>(
    applying: &[&'a dyn Probe],
    order: &[String],
    preferred: Option<&str>,
) -> Result<Option<&'a dyn Probe>, Error> {
    if let Some(pref) = preferred {
        return match applying.iter().find(|p| p.name() == pref) {
            Some(p) => Ok(Some(*p)),
            None => Err(Error::PreferredProbeNotApplying {
                probe: pref.to_string(),
            }),
        };
    }
    let rank = |name: &str| order.iter().position(|o| o == name).unwrap_or(usize::MAX);
    Ok(applying
        .iter()
        .enumerate()
        .min_by_key(|(i, p)| (rank(p.name()), *i))
        .map(|(_, p)| *p))
}

/// Collect build plans from a set of applying probes.
///
/// Order matches the input slice. Output is deterministic given
/// deterministic probe implementations (the spec's reproducibility
/// invariant).
pub fn build_plans(
    applying: &[&dyn Probe],
    source_tree: &Path,
    env: &BuildEnv,
) -> Vec<ProbePlan> {
    applying
        .iter()
        .map(|p| ProbePlan {
            probe: p.name().to_string(),
            plan: p.build_plan(source_tree, env),
            // The check command is rendered in the pipeline's
            // `collect_build_plans` (which has the recipe `[check]`
            // override and policy); this lower-level helper has neither.
            check_command: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::PathPattern;
    use pkg_build::NetMode;
    use std::path::PathBuf;

    struct Stub {
        name: &'static str,
        applies: bool,
    }

    impl Probe for Stub {
        fn name(&self) -> &str {
            self.name
        }
        fn applies(&self, _src: &Path) -> bool {
            self.applies
        }
        fn owned_files(&self, _src: &Path) -> Vec<PathPattern> {
            Vec::new()
        }
        fn build_plan(&self, source_tree: &Path, _env: &BuildEnv) -> BuildPlan {
            BuildPlan {
                source_tree: source_tree.to_path_buf(),
                phases: Vec::new(),
                env: Vec::new(),
                net: NetMode::None,
                sysroot: None,
                work_dir: None,
            }
        }
    }

    fn env() -> BuildEnv {
        BuildEnv {
            extra_env: Vec::new(),
            env_ops: Vec::new(),
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: Vec::new(),
            libdir: "lib".into(),
            serial: false,
            hardening: true,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
        }
    }

    fn boxed(name: &'static str, applies: bool) -> Box<dyn Probe> {
        Box::new(Stub { name, applies })
    }

    #[test]
    fn filter_lib_recipe_drops_cargo_only_for_lib() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("cargo", true), boxed("rustcrate", true)];
        let applying: Vec<&dyn Probe> = probes.iter().map(|p| p.as_ref()).collect();

        // Not a crate_type = "lib" recipe: both probes survive.
        let kept = filter_lib_recipe(applying.clone(), false);
        assert_eq!(kept.iter().map(|p| p.name()).collect::<Vec<_>>(), ["cargo", "rustcrate"]);

        // The rustlib sibling: the bin-building cargo probe is dropped so
        // rustcrate builds the library half.
        let kept = filter_lib_recipe(applying, true);
        assert_eq!(kept.iter().map(|p| p.name()).collect::<Vec<_>>(), ["rustcrate"]);
    }

    #[test]
    fn detect_applying_filters() {
        let probes: Vec<Box<dyn Probe>> = vec![
            boxed("a", true),
            boxed("b", false),
            boxed("c", true),
        ];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let names: Vec<&str> = applying.iter().map(|p| p.name()).collect();
        assert_eq!(names, vec!["a", "c"]);
    }

    #[test]
    fn detect_applying_preserves_input_order() {
        let probes: Vec<Box<dyn Probe>> = vec![
            boxed("z", true),
            boxed("y", false),
            boxed("x", true),
            boxed("w", true),
        ];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let names: Vec<&str> = applying.iter().map(|p| p.name()).collect();
        assert_eq!(names, vec!["z", "x", "w"]);
    }

    #[test]
    fn detect_applying_empty_set_returns_empty() {
        let probes: Vec<Box<dyn Probe>> = Vec::new();
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        assert!(applying.is_empty());
    }

    #[test]
    fn detect_applying_all_reject_returns_empty() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("a", false), boxed("b", false)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        assert!(applying.is_empty());
    }

    #[test]
    fn detect_applying_duplicate_name_rejected() {
        let probes: Vec<Box<dyn Probe>> =
            vec![boxed("dup", true), boxed("other", true), boxed("dup", false)];
        match detect_applying(&probes, Path::new("/src")) {
            Err(Error::ProbeDuplicateName { name }) => assert_eq!(name, "dup"),
            Err(e) => panic!("expected ProbeDuplicateName, got error {e:?}"),
            Ok(_) => panic!("expected ProbeDuplicateName, got Ok"),
        }
    }

    #[test]
    fn build_plans_collects_one_per_applying() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("a", true), boxed("b", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let plans = build_plans(&applying, Path::new("/src"), &env());
        assert_eq!(plans.len(), 2);
        assert_eq!(plans[0].probe, "a");
        assert_eq!(plans[1].probe, "b");
        assert_eq!(plans[0].plan.source_tree, PathBuf::from("/src"));
    }

    #[test]
    fn build_plans_preserves_order() {
        let probes: Vec<Box<dyn Probe>> = vec![
            boxed("first", true),
            boxed("second", true),
            boxed("third", true),
        ];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let plans = build_plans(&applying, Path::new("/src"), &env());
        let names: Vec<&str> = plans.iter().map(|p| p.probe.as_str()).collect();
        assert_eq!(names, vec!["first", "second", "third"]);
    }

    #[test]
    fn build_plans_passes_source_tree_through() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("a", true)];
        let applying = detect_applying(&probes, Path::new("/some/where")).unwrap();
        let plans = build_plans(&applying, Path::new("/some/where"), &env());
        assert_eq!(plans[0].plan.source_tree, PathBuf::from("/some/where"));
    }

    #[test]
    fn build_plans_on_empty_applying_returns_empty() {
        let plans = build_plans(&[], Path::new("/src"), &env());
        assert!(plans.is_empty());
    }

    fn order(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn select_winner_empty_applying_is_none() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("a", false)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        assert!(select_winner(&applying, &order(&["a"]), None).unwrap().is_none());
    }

    #[test]
    fn select_winner_single_applying_wins_regardless_of_order() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("autotools", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let w = select_winner(&applying, &order(&["meson", "cmake"]), None).unwrap();
        assert_eq!(w.unwrap().name(), "autotools");
    }

    #[test]
    fn select_winner_picks_lowest_rank() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("autotools", true), boxed("cmake", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        // cmake outranks autotools in this order, even though autotools
        // is first in the input slice.
        let w = select_winner(&applying, &order(&["meson", "cmake", "autotools"]), None).unwrap();
        assert_eq!(w.unwrap().name(), "cmake");
    }

    #[test]
    fn select_winner_unranked_ranks_last() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("stranger", true), boxed("cmake", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let w = select_winner(&applying, &order(&["cmake"]), None).unwrap();
        assert_eq!(w.unwrap().name(), "cmake");
    }

    #[test]
    fn select_winner_all_unranked_breaks_tie_by_input_order() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("x", true), boxed("y", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let w = select_winner(&applying, &order(&["meson"]), None).unwrap();
        assert_eq!(w.unwrap().name(), "x");
    }

    #[test]
    fn force_applying_pulls_in_a_backed_off_probe() {
        // make backed off (`applies` false), but `[build] makefile`
        // forces it in so it can win selection.
        let probes: Vec<Box<dyn Probe>> = vec![boxed("autotools", true), boxed("make", false)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        assert!(!applying.iter().any(|p| p.name() == "make"));
        let forced = force_applying(applying, &probes, "make");
        assert!(forced.iter().any(|p| p.name() == "make"));
        let w = select_winner(&forced, &order(&["autotools", "make"]), Some("make")).unwrap();
        assert_eq!(w.unwrap().name(), "make");
    }

    #[test]
    fn force_applying_is_noop_when_already_present() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("make", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let forced = force_applying(applying, &probes, "make");
        assert_eq!(forced.iter().filter(|p| p.name() == "make").count(), 1);
    }

    #[test]
    fn force_applying_unknown_probe_is_noop() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("autotools", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let forced = force_applying(applying, &probes, "make");
        assert!(!forced.iter().any(|p| p.name() == "make"));
        assert_eq!(forced.len(), 1);
    }

    #[test]
    fn select_winner_preferred_wins_over_precedence() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("autotools", true), boxed("cmake", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let w = select_winner(&applying, &order(&["cmake", "autotools"]), Some("autotools")).unwrap();
        assert_eq!(w.unwrap().name(), "autotools");
    }

    #[test]
    fn select_winner_preferred_not_applying_errors() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("cmake", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        match select_winner(&applying, &order(&["cmake"]), Some("autotools")) {
            Err(Error::PreferredProbeNotApplying { probe }) => assert_eq!(probe, "autotools"),
            Err(e) => panic!("expected PreferredProbeNotApplying, got {e:?}"),
            Ok(_) => panic!("expected PreferredProbeNotApplying, got Ok"),
        }
    }

    #[test]
    fn filter_disabled_drops_named_probes() {
        let probes: Vec<Box<dyn Probe>> = vec![
            boxed("autotools", true),
            boxed("meson", true),
            boxed("cmake", true),
        ];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let disabled: BTreeSet<String> = ["autotools".to_string()].into_iter().collect();
        let kept = filter_disabled(applying, &disabled);
        let names: Vec<&str> = kept.iter().map(|p| p.name()).collect();
        assert_eq!(names, vec!["meson", "cmake"]);
    }

    #[test]
    fn filter_disabled_empty_set_passes_through() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("a", true), boxed("b", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let disabled: BTreeSet<String> = BTreeSet::new();
        let kept = filter_disabled(applying, &disabled);
        let names: Vec<&str> = kept.iter().map(|p| p.name()).collect();
        assert_eq!(names, vec!["a", "b"]);
    }

    #[test]
    fn filter_disabled_unknown_name_silently_ignored() {
        // Disabling a probe that isn't even in the applying set is not
        // an error -- the recipe author may have written defensively
        // against a probe that doesn't apply to this tree.
        let probes: Vec<Box<dyn Probe>> = vec![boxed("autotools", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let disabled: BTreeSet<String> = ["nonexistent".to_string()].into_iter().collect();
        let kept = filter_disabled(applying, &disabled);
        let names: Vec<&str> = kept.iter().map(|p| p.name()).collect();
        assert_eq!(names, vec!["autotools"]);
    }

    #[test]
    fn filter_disabled_disabling_all_returns_empty() {
        let probes: Vec<Box<dyn Probe>> = vec![boxed("a", true), boxed("b", true)];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let disabled: BTreeSet<String> =
            ["a".to_string(), "b".to_string()].into_iter().collect();
        let kept = filter_disabled(applying, &disabled);
        assert!(kept.is_empty());
    }

    #[test]
    fn filter_disabled_preserves_order() {
        let probes: Vec<Box<dyn Probe>> = vec![
            boxed("first", true),
            boxed("skipme", true),
            boxed("second", true),
            boxed("third", true),
        ];
        let applying = detect_applying(&probes, Path::new("/src")).unwrap();
        let disabled: BTreeSet<String> = ["skipme".to_string()].into_iter().collect();
        let kept = filter_disabled(applying, &disabled);
        let names: Vec<&str> = kept.iter().map(|p| p.name()).collect();
        assert_eq!(names, vec!["first", "second", "third"]);
    }
}
