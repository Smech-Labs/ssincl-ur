use std::collections::BTreeSet;

use pkg_set::{
    Error, Member, MergedSets, SetsJson, collisions, is_set_ref, parse_member, parse_set_toml,
    set_ref_name, split_package_member,
};

fn sets_json(pairs: &[(&str, Option<&str>, &[&str])]) -> SetsJson {
    let doc = |name: &str, desc: Option<&str>, members: &[&str]| {
        let mut s = String::from("[set]\n");
        s.push_str(&format!("name = \"{name}\"\n"));
        if let Some(d) = desc {
            s.push_str(&format!("description = \"{d}\"\n"));
        }
        let ms: Vec<String> = members.iter().map(|m| format!("\"{m}\"")).collect();
        s.push_str(&format!("members = [{}]\n", ms.join(", ")));
        s
    };
    let defs = pairs
        .iter()
        .map(|(n, d, m)| parse_set_toml(&doc(n, *d, m)).unwrap());
    SetsJson::from_defs(defs)
}

#[test]
fn sigil_helpers() {
    assert!(is_set_ref("+dev-tools"));
    assert!(!is_set_ref("dev-tools"));
    assert!(!is_set_ref("+")); // bare sigil is not a reference
    assert!(!is_set_ref("gtk+")); // trailing + is a package name
    assert_eq!(set_ref_name("+dev-tools"), Some("dev-tools"));
    assert_eq!(set_ref_name("gcc"), None);
    assert_eq!(set_ref_name("+"), None);
}

fn pkg(name: &str, subpkg: Option<&str>) -> Member {
    Member::Package { name: name.into(), subpkg: subpkg.map(str::to_string) }
}

#[test]
fn member_classification() {
    assert_eq!(parse_member("gcc", "s").unwrap(), pkg("gcc", None));
    assert_eq!(parse_member("gtk+", "s").unwrap(), pkg("gtk+", None));
    assert_eq!(parse_member("libstdc++", "s").unwrap(), pkg("libstdc++", None));
    assert_eq!(parse_member("+rust", "s").unwrap(), Member::Set("rust".into()));
}

#[test]
fn coordinate_member_narrows_to_one_subpkg() {
    assert_eq!(parse_member("vim/minimal", "s").unwrap(), pkg("vim", Some("minimal")));
    // A variant suffix belongs to the subpkg: split at the FIRST slash.
    assert_eq!(
        parse_member("coreutils/lang/af", "s").unwrap(),
        pkg("coreutils", Some("lang/af"))
    );
    assert_eq!(split_package_member("vim/minimal"), ("vim", Some("minimal")));
    assert_eq!(split_package_member("coreutils/lang/af"), ("coreutils", Some("lang/af")));
    assert_eq!(split_package_member("vim"), ("vim", None));
}

#[test]
fn member_rejections() {
    assert!(matches!(parse_member("", "s"), Err(Error::EmptyMember { .. })));
    assert!(matches!(parse_member("+", "s"), Err(Error::EmptyMember { .. })));
    assert!(matches!(
        parse_member("+dev-tools@Common", "s"),
        Err(Error::RepoQualifiedRef(_))
    ));
    // A member is version-blind and chain-wide: neither sigil is a member's.
    assert!(matches!(
        parse_member("vim=9.1", "s"),
        Err(Error::VersionedMember { .. })
    ));
    assert!(matches!(
        parse_member("vim@Common", "s"),
        Err(Error::RepoQualifiedMember { .. })
    ));
    // Half a coordinate names nothing.
    assert!(matches!(parse_member("vim/", "s"), Err(Error::EmptyCoordinate { .. })));
    assert!(matches!(parse_member("/minimal", "s"), Err(Error::EmptyCoordinate { .. })));
    assert!(matches!(
        parse_member("vim/minimal@Common", "s"),
        Err(Error::RepoQualifiedMember { .. })
    ));
    assert!(matches!(
        parse_member("vim/minimal=9.1", "s"),
        Err(Error::VersionedMember { .. })
    ));
}

#[test]
fn parse_valid_set() {
    let def = parse_set_toml(
        r#"
[set]
name = "dev-tools"
description = "compilers"
members = ["gcc", "binutils", "+rust"]
"#,
    )
    .unwrap();
    assert_eq!(def.name, "dev-tools");
    assert_eq!(def.description.as_deref(), Some("compilers"));
    assert_eq!(def.members, vec!["gcc", "binutils", "+rust"]);
}

#[test]
fn parse_defaults_and_rejections() {
    // description + members both optional-defaulted
    let def = parse_set_toml("[set]\nname = \"empty\"\n").unwrap();
    assert!(def.description.is_none());
    assert!(def.members.is_empty());

    assert!(matches!(parse_set_toml("[set]\nname = \"\"\n"), Err(Error::EmptyName)));
    assert!(matches!(
        parse_set_toml("[set]\nname = \"+x\"\n"),
        Err(Error::SigiledName(_))
    ));
    // bad member surfaces at parse time, not expand time
    assert!(matches!(
        parse_set_toml("[set]\nname = \"x\"\nmembers = [\"\"]\n"),
        Err(Error::EmptyMember { .. })
    ));
    // not TOML / missing [set]
    assert!(matches!(parse_set_toml("not = toml = bad"), Err(Error::Toml(_))));
    assert!(matches!(parse_set_toml("[other]\n"), Err(Error::Toml(_))));
    // a misspelled key would otherwise publish an empty or undescribed set
    assert!(matches!(
        parse_set_toml("[set]\nname = \"dev\"\nmember = [\"gcc\"]\n"),
        Err(Error::Toml(_))
    ));
    assert!(matches!(
        parse_set_toml("[set]\nname = \"dev\"\ndescripton = \"d\"\n"),
        Err(Error::Toml(_))
    ));
    assert!(matches!(
        parse_set_toml("[set]\nname = \"dev\"\n[sets]\nname = \"x\"\n"),
        Err(Error::Toml(_))
    ));
}

#[test]
fn sets_json_round_trip() {
    let sj = sets_json(&[("dev", Some("d"), &["gcc", "+rust"])]);
    let s = sj.to_json().unwrap();
    let back = SetsJson::from_json(&s).unwrap();
    assert_eq!(sj, back);
    let err = SetsJson::from_json("{ bad").unwrap_err();
    assert!(matches!(err, Error::Json(_)));
    assert!(std::error::Error::source(&err).is_some());
    // description is omitted from json when absent
    let none = sets_json(&[("d", None, &["gcc"])]).to_json().unwrap();
    assert!(!none.contains("description"));
}

#[test]
fn union_members_across_chain() {
    // Base ships gcc/make; Common adds cmake and re-lists gcc.
    let common = sets_json(&[("dev", Some("common desc"), &["cmake", "gcc"])]);
    let base = sets_json(&[("dev", Some("base desc"), &["gcc", "make"])]);
    let merged = MergedSets::union_chain(&[common, base]); // common highest
    let entry = merged.get("dev").unwrap();
    // higher-precedence members first, deduped, then lower's new members
    assert_eq!(entry.members, vec!["cmake", "gcc", "make"]);
    // description from highest-precedence repo that carries one
    assert_eq!(entry.description.as_deref(), Some("common desc"));
    assert!(merged.contains("dev"));
    assert_eq!(merged.names().collect::<Vec<_>>(), vec!["dev"]);
}

#[test]
fn union_description_falls_through_to_lower_repo() {
    let top = sets_json(&[("dev", None, &["a"])]);
    let low = sets_json(&[("dev", Some("from low"), &["b"])]);
    let merged = MergedSets::union_chain(&[top, low]);
    assert_eq!(merged.get("dev").unwrap().description.as_deref(), Some("from low"));
}

#[test]
fn expand_flat_and_deduped() {
    let merged = MergedSets::union_chain(&[sets_json(&[("dev", None, &["gcc", "make", "gcc"])])]);
    assert_eq!(merged.expand("dev").unwrap(), vec!["gcc", "make"]);
}

#[test]
fn expand_nested_depth_first_dedup() {
    let sj = sets_json(&[
        ("all", None, &["+dev", "+editors", "git"]),
        ("dev", None, &["gcc", "make"]),
        ("editors", None, &["vim", "gcc"]), // gcc dup across nested
    ]);
    let merged = MergedSets::union_chain(&[sj]);
    assert_eq!(merged.expand("all").unwrap(), vec!["gcc", "make", "vim", "git"]);
}

#[test]
fn expand_keeps_coordinates_verbatim_and_distinct() {
    // A coordinate survives flattening as written -- it is what the client's
    // spec pipeline takes -- and `vim` is a different selection from
    // `vim/minimal`, so neither dedups the other away.
    let sj = sets_json(&[
        ("lamp", None, &["apache/server", "mariadb/server", "+editors"]),
        ("editors", None, &["vim/minimal", "vim", "apache/server"]),
    ]);
    let merged = MergedSets::union_chain(&[sj]);
    assert_eq!(
        merged.expand("lamp").unwrap(),
        vec!["apache/server", "mariadb/server", "vim/minimal", "vim"]
    );
}

#[test]
fn expand_unknown_top_and_nested() {
    let merged = MergedSets::union_chain(&[sets_json(&[("dev", None, &["+missing", "gcc"])])]);
    assert!(matches!(merged.expand("nope"), Err(Error::UnknownSet(n)) if n == "nope"));
    match merged.expand("dev") {
        Err(Error::UnknownNestedSet { from, referenced }) => {
            assert_eq!(from, "dev");
            assert_eq!(referenced, "missing");
        }
        other => panic!("expected UnknownNestedSet, got {other:?}"),
    }
}

#[test]
fn expand_self_cycle() {
    let merged = MergedSets::union_chain(&[sets_json(&[("loop", None, &["+loop"])])]);
    match merged.expand("loop") {
        Err(Error::Cycle(path)) => assert_eq!(path, "+loop -> +loop"),
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn expand_multi_hop_cycle() {
    let sj = sets_json(&[
        ("a", None, &["+b"]),
        ("b", None, &["+c"]),
        ("c", None, &["+a"]),
    ]);
    let merged = MergedSets::union_chain(&[sj]);
    match merged.expand("a") {
        Err(Error::Cycle(path)) => assert_eq!(path, "+a -> +b -> +c -> +a"),
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn check_cycles_tolerates_cross_registry_refs() {
    // "+external" is defined in another registry of the chain, absent here.
    // check_cycles treats it as a leaf (no error), unlike expand.
    let merged = MergedSets::union_chain(&[sets_json(&[("dev", None, &["+external", "gcc"])])]);
    assert!(merged.check_cycles().is_ok());
    // expand, which demands full resolution, does flag it.
    assert!(matches!(
        merged.expand("dev"),
        Err(Error::UnknownNestedSet { .. })
    ));
}

#[test]
fn check_cycles_still_catches_local_loops() {
    let self_loop = MergedSets::union_chain(&[sets_json(&[("a", None, &["+a"])])]);
    assert!(matches!(self_loop.check_cycles(), Err(Error::Cycle(_))));

    let multi = MergedSets::union_chain(&[sets_json(&[
        ("a", None, &["+b"]),
        ("b", None, &["+a"]),
    ])]);
    match multi.check_cycles() {
        Err(Error::Cycle(path)) => assert_eq!(path, "+a -> +b -> +a"),
        other => panic!("expected Cycle, got {other:?}"),
    }
}

#[test]
fn set_package_name_collisions() {
    let pkgs: BTreeSet<String> = ["gcc", "dev-tools"].iter().map(|s| s.to_string()).collect();
    let hits = collisions(["dev-tools", "editors", "gcc"], &pkgs);
    assert_eq!(hits, vec!["dev-tools", "gcc"]); // order-stable in input order
    assert!(collisions(["editors"], &pkgs).is_empty());
}

#[test]
fn empty_chain_and_missing_set() {
    let merged = MergedSets::union_chain(&[]);
    assert!(!merged.contains("anything"));
    assert!(matches!(merged.expand("anything"), Err(Error::UnknownSet(_))));
    assert!(merged.check_cycles().is_ok());
}

#[test]
fn diamond_graph_expands_and_checks_in_linear_time() {
    let levels = 30;
    let mut defs: Vec<(String, Vec<String>)> = Vec::new();
    for i in 0..levels {
        let next = vec![format!("+a{}", i + 1), format!("+b{}", i + 1)];
        defs.push((format!("a{i}"), next.clone()));
        defs.push((format!("b{i}"), next));
    }
    defs.push((format!("a{levels}"), vec!["x".into(), "y".into()]));
    defs.push((format!("b{levels}"), vec!["y".into(), "z".into()]));
    let json = serde_json::json!({
        "sets": defs
            .iter()
            .map(|(n, m)| (n.clone(), serde_json::json!({ "members": m })))
            .collect::<serde_json::Map<_, _>>()
    });
    let merged = MergedSets::union_chain(&[SetsJson::from_json(&json.to_string()).unwrap()]);
    let start = std::time::Instant::now();
    assert_eq!(merged.expand("a0").unwrap(), vec!["x", "y", "z"]);
    assert!(merged.check_cycles().is_ok());
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn malformed_members_from_json_fail_expand_and_check_cycles() {
    let one = |member: &str| {
        let json = serde_json::json!({ "sets": { "s": { "members": [member] } } });
        MergedSets::union_chain(&[SetsJson::from_json(&json.to_string()).unwrap()])
    };
    let m = one("");
    assert!(matches!(m.expand("s"), Err(Error::EmptyMember { .. })));
    assert!(matches!(m.check_cycles(), Err(Error::EmptyMember { .. })));
    let m = one("+a@repo");
    assert!(matches!(m.expand("s"), Err(Error::RepoQualifiedRef(_))));
    assert!(matches!(m.check_cycles(), Err(Error::RepoQualifiedRef(_))));
    let m = one("vim=9");
    assert!(matches!(m.expand("s"), Err(Error::VersionedMember { .. })));
    assert!(matches!(m.check_cycles(), Err(Error::VersionedMember { .. })));
    let m = one("/x");
    assert!(matches!(m.expand("s"), Err(Error::EmptyCoordinate { .. })));
    assert!(matches!(m.check_cycles(), Err(Error::EmptyCoordinate { .. })));
}

#[test]
fn duplicate_members_in_one_json_set_collapse_on_union() {
    let sj = SetsJson::from_json(r#"{"sets":{"s":{"members":["gcc","+t","gcc","+t"]}}}"#).unwrap();
    let merged = MergedSets::union_chain(&[sj]);
    assert_eq!(merged.get("s").unwrap().members, vec!["gcc", "+t"]);
}

type ErrCheck = fn(&Error) -> bool;

#[test]
fn member_grammar_follows_pkg_format_rules() {
    let cases: &[(&str, ErrCheck)] = &[
        ("+", |e| matches!(e, Error::EmptyMember { .. })),
        ("+a/b", |e| matches!(e, Error::InvalidSetRef { reference, .. } if reference == "a/b")),
        ("++a", |e| matches!(e, Error::InvalidSetRef { .. })),
        ("+a b", |e| matches!(e, Error::InvalidSetRef { .. })),
        ("a//b", |e| matches!(e, Error::InvalidMember { member, .. } if member == "a//b")),
        ("a/b/", |e| matches!(e, Error::InvalidMember { .. })),
        ("a/./b", |e| matches!(e, Error::InvalidMember { .. })),
        ("a b", |e| matches!(e, Error::InvalidMember { .. })),
        ("a:b/c", |e| matches!(e, Error::InvalidMember { .. })),
        ("a/b@r", |e| matches!(e, Error::RepoQualifiedMember { .. })),
    ];
    for (raw, want) in cases {
        let err = parse_member(raw, "s").unwrap_err();
        assert!(want(&err), "{raw:?} -> {err:?}");
    }
    assert_eq!(parse_member("coreutils/lang/af", "s").unwrap(), pkg("coreutils", Some("lang/af")));
}

#[test]
fn set_names_follow_package_name_rules() {
    let toml = |n: &str| parse_set_toml(&format!("[set]\nname = \"{n}\"\n"));
    assert!(matches!(toml("a/b"), Err(Error::InvalidSetName { .. })));
    assert!(matches!(toml("a b"), Err(Error::InvalidSetName { .. })));
    assert!(toml("dev-tools_1.0+x").is_ok());

    let json = |k: &str| SetsJson::from_json(&format!(r#"{{"sets":{{"{k}":{{"members":["gcc"]}}}}}}"#));
    assert!(matches!(json(""), Err(Error::EmptyName)));
    assert!(matches!(json("+x"), Err(Error::SigiledName(_))));
    assert!(matches!(json("a/b"), Err(Error::InvalidSetName { .. })));
    assert!(json("dev-tools").is_ok());
}

fn chain(len: usize) -> MergedSets {
    let mut sets = serde_json::Map::new();
    for i in 0..len {
        let members = if i + 1 < len { vec![format!("+s{}", i + 1)] } else { vec!["gcc".to_string()] };
        sets.insert(format!("s{i}"), serde_json::json!({ "members": members }));
    }
    let doc = serde_json::json!({ "sets": sets }).to_string();
    MergedSets::union_chain(&[SetsJson::from_json(&doc).unwrap()])
}

#[test]
fn nesting_is_capped_without_overflowing_the_stack() {
    let deep = chain(100_000);
    let err = deep.expand("s0").unwrap_err();
    assert!(
        matches!(&err, Error::SetTooDeep { root, limit, .. } if root == "s0" && *limit == pkg_set::MAX_SET_DEPTH),
        "{err:?}"
    );
    assert!(matches!(deep.check_cycles(), Err(Error::SetTooDeep { .. })));

    let at_cap = chain(pkg_set::MAX_SET_DEPTH);
    assert_eq!(at_cap.expand("s0").unwrap(), vec!["gcc"]);
    at_cap.check_cycles().unwrap();

    let over = chain(pkg_set::MAX_SET_DEPTH + 1);
    assert!(matches!(over.expand("s0"), Err(Error::SetTooDeep { set, .. }) if set == "s64"));
    assert!(matches!(over.check_cycles(), Err(Error::SetTooDeep { .. })));
}

#[test]
fn depth_cap_sees_through_memoized_sets() {
    // root reaches s1 first directly, then again via a 64-long detour.
    let mut sets = serde_json::Map::new();
    sets.insert("root".into(), serde_json::json!({ "members": ["+s1", "+d0"] }));
    for i in 0..63 {
        let next = if i < 62 { format!("+d{}", i + 1) } else { "+s1".to_string() };
        sets.insert(format!("d{i}"), serde_json::json!({ "members": [next] }));
    }
    sets.insert("s1".into(), serde_json::json!({ "members": ["gcc"] }));
    let doc = serde_json::json!({ "sets": sets }).to_string();
    let merged = MergedSets::union_chain(&[SetsJson::from_json(&doc).unwrap()]);
    assert!(matches!(merged.expand("root"), Err(Error::SetTooDeep { set, .. }) if set == "s1"));
    assert!(matches!(merged.check_cycles(), Err(Error::SetTooDeep { .. })));
}

#[test]
fn a_memoized_set_counts_its_own_nesting_against_the_cap() {
    // s1 is two deep; under a 63-deep stack that is one past the cap.
    let mut sets = serde_json::Map::new();
    sets.insert("root".into(), serde_json::json!({ "members": ["+s1", "+d0"] }));
    for i in 0..62 {
        let next = if i < 61 { format!("+d{}", i + 1) } else { "+s1".to_string() };
        sets.insert(format!("d{i}"), serde_json::json!({ "members": [next] }));
    }
    sets.insert("s1".into(), serde_json::json!({ "members": ["+s2"] }));
    sets.insert("s2".into(), serde_json::json!({ "members": ["gcc"] }));
    let doc = serde_json::json!({ "sets": sets }).to_string();
    let merged = MergedSets::union_chain(&[SetsJson::from_json(&doc).unwrap()]);
    assert!(matches!(merged.expand("root"), Err(Error::SetTooDeep { set, .. }) if set == "s1"));
}
