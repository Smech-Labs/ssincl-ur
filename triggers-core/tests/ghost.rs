use triggers_core::{default_ruleset, ghost_paths};

#[test]
fn ghost_paths_have_owning_trigger() {
    let rules = default_ruleset();
    for path in ghost_paths() {
        let owned = rules
            .iter()
            .any(|r| r.sandbox.write_paths.iter().any(|w| w == path));
        assert!(
            owned,
            "ghost path {path} is not claimed by any trigger's sandbox.write_paths; \
             either remove it from ghost_paths() or add it to the responsible rule",
        );
    }
}

#[test]
fn ghost_paths_are_nonempty_and_absolute() {
    let paths = ghost_paths();
    assert!(!paths.is_empty());
    for path in paths {
        assert!(path.starts_with('/'), "ghost path must be absolute: {path}");
    }
}

#[test]
fn ghost_paths_have_no_duplicates() {
    let paths = ghost_paths();
    let mut sorted: Vec<&&str> = paths.iter().collect();
    sorted.sort();
    let dedup_len = {
        let mut s = sorted.clone();
        s.dedup();
        s.len()
    };
    assert_eq!(sorted.len(), dedup_len);
}
