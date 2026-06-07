//! Bring the journal's `targets.state` back into sync with the
//! canonical recipe tree at startup.
//!
//! Two ways a target can end up `proposed` while the canonical
//! tree already has the recipe:
//!
//! 1. The TUI approve flow's bare-fallback path ran (operator
//!    approved a proposal while `canonical_recipes_root` was
//!    unset). [`crate::review`] now refuses to take that path, but
//!    historical rows in long-lived journals still carry it.
//! 2. An operator hand-edited the canonical tree -- placed a
//!    recipe under `recipes/<name>/` and appended a `[[recipe]]
//!    path = "recipes/<name>"` to `registry.toml` -- without going
//!    through `proposal_decide`. This is a supported workflow
//!    (the proposal's `winning_attempt.recipe_path` ends up
//!    pointing at the canonical path itself, not at a candidate
//!    dir), but nothing advances the target.
//!
//! Both cases collapse into a single rule: if the canonical tree
//! lists a recipe and the matching target is in `Proposed`,
//! advance it to `Promoted`. We deliberately leave the other
//! pre-terminal states (`Pending`, `Building`, `Blocked`) alone --
//! those signal in-flight or queued work that the runner owns;
//! treating them as candidates for reconciliation would race with
//! the runner.

use std::fs;
use std::io;
use std::path::Path;

use crate::error::Error;
use crate::journal::Journal;
use crate::model::TargetState;

/// What [`reconcile_registry_with_targets`] actually did. Surfaced
/// to the caller so the startup log can show each advance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Targets we advanced from `Proposed` to `Promoted`. Each
    /// entry is `(name, target_id_str)`.
    pub advanced: Vec<(String, String)>,
    /// Registry entries with no matching `Proposed` target. Not an
    /// error -- could be a recipe whose target is already
    /// `Promoted` (the common case), a recipe scoped to a closure
    /// the journal hasn't loaded yet, or a recipe that was added
    /// to the registry by hand and was never seeded as a target.
    pub no_proposed_target: Vec<String>,
}

/// Walk `<canonical_root>/registry.toml`, and for each
/// `[[recipe]] path = "recipes/<name>"` entry, advance any matching
/// target in `Proposed` state to `Promoted`. Idempotent: re-running
/// against a journal where every target is already `Promoted` is a
/// no-op.
///
/// Missing or empty `registry.toml` is not an error -- a fresh
/// deployment may not have written one yet.
///
/// Callers that need a uniform "log each advance" wrapper should
/// reach for [`reconcile_and_log`] instead.
pub fn reconcile_registry_with_targets(
    journal: &Journal,
    canonical_root: &Path,
) -> Result<ReconcileOutcome, Error> {
    let registry_path = canonical_root.join("registry.toml");
    let names = match read_registered_recipe_names(&registry_path)? {
        Some(n) => n,
        None => return Ok(ReconcileOutcome::default()),
    };

    let mut outcome = ReconcileOutcome::default();
    for name in &names {
        let matches = journal.list_targets_by_name_in_state(name, TargetState::Proposed)?;
        if matches.is_empty() {
            outcome.no_proposed_target.push(name.clone());
            continue;
        }
        for target in &matches {
            journal.advance_target_state(&target.id, TargetState::Promoted)?;
            outcome
                .advanced
                .push((target.name.clone(), target.id.as_str().to_string()));
        }
    }
    Ok(outcome)
}

/// Parse the `[[recipe]]` array from a `registry.toml`. Each
/// entry's `path` field is expected to look like
/// `recipes/<name>`; we strip the prefix and return the names.
/// Entries with malformed shapes are skipped (not errors) so a
/// hand-edited registry that picks up an unusual subdir layout
/// doesn't wedge the reconcile pass.
///
/// Returns `Ok(None)` when the file is missing or empty.
/// Pub for the `license-gaps` CLI, which walks the same registry
/// listing the reconcile pass uses.
pub fn read_registered_recipe_names(registry: &Path) -> Result<Option<Vec<String>>, Error> {
    let text = match fs::read_to_string(registry) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(Error::from(source)),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "registry.toml",
        reason: format!("parse {}: {e}", registry.display()),
    })?;
    let Some(arr) = doc.get("recipe").and_then(|v| v.as_array()) else {
        return Ok(Some(Vec::new()));
    };
    let mut names = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(path_str) = entry.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(name) = path_str.strip_prefix("recipes/") {
            if !name.is_empty() && !name.contains('/') {
                names.push(name.to_string());
            }
        }
    }
    Ok(Some(names))
}

/// Convenience wrapper for binary startup paths: runs
/// [`reconcile_registry_with_targets`] and emits a stderr line per
/// advance. Swallows the result; reconciliation is best-effort at
/// startup and never blocks the binary from running. Returns the
/// number of advances so callers can decide whether to also log a
/// summary.
///
/// `canonical_root` is optional because not every deployment
/// configures it; an absent root is a clean no-op (no reconcile
/// possible, no warning printed).
pub fn reconcile_and_log(
    journal: &Journal,
    canonical_root: Option<&Path>,
    invocation_tag: &str,
) -> usize {
    let Some(root) = canonical_root else {
        return 0;
    };
    match reconcile_registry_with_targets(journal, root) {
        Ok(out) => {
            for (name, id) in &out.advanced {
                eprintln!(
                    "{invocation_tag}: reconciled target {name} ({id}): proposed -> promoted (registry.toml lists it)"
                );
            }
            out.advanced.len()
        }
        Err(e) => {
            eprintln!("{invocation_tag}: reconcile failed: {e}");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::ClosureId;
    use crate::journal::Journal;
    use crate::rows::{NewClosure, NewTarget};
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn open_journal(dir: &Path) -> Journal {
        Journal::open_or_init(&dir.join("journal.sqlite")).unwrap()
    }

    fn seed_closure(j: &Journal, name: &str) -> ClosureId {
        j.insert_closure(&NewClosure {
            name: name.to_string(),
            spec_path: String::new(),
        })
        .unwrap()
    }

    fn seed_target(j: &Journal, closure: &ClosureId, name: &str, state: TargetState) -> String {
        let id = j
            .insert_target(&NewTarget {
                closure_id: closure.clone(),
                name: name.to_string(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(format!("/abs/{name}")),
            })
            .unwrap();
        if !matches!(state, TargetState::Pending) {
            j.advance_target_state(&id, state).unwrap();
        }
        id.as_str().to_string()
    }

    fn write_registry(root: &Path, names: &[&str]) -> PathBuf {
        fs::create_dir_all(root).unwrap();
        let mut text = String::from(
            "[registry]\nname = \"test\"\ndescription = \"t\"\n",
        );
        for n in names {
            text.push_str("\n[[recipe]]\n");
            text.push_str(&format!("path = \"recipes/{n}\"\n"));
        }
        let path = root.join("registry.toml");
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn advances_proposed_target_for_registered_recipe() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let tid = seed_target(&j, &c, "m4", TargetState::Proposed);
        let canon = tmp.path().join("canonical");
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.advanced.len(), 1);
        assert_eq!(outcome.advanced[0].0, "m4");
        assert_eq!(outcome.advanced[0].1, tid);
        assert!(outcome.no_proposed_target.is_empty());

        let t = j
            .get_target(&crate::id::TargetId::from(tid.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(t.state, TargetState::Promoted);
    }

    #[test]
    fn skips_targets_in_terminal_or_in_flight_states() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        // Each of these is a state we leave alone.
        seed_target(&j, &c, "promoted-already", TargetState::Promoted);
        seed_target(&j, &c, "pending-untouched", TargetState::Pending);
        seed_target(&j, &c, "building-untouched", TargetState::Building);
        seed_target(&j, &c, "blocked-untouched", TargetState::Blocked);
        seed_target(&j, &c, "abandoned-untouched", TargetState::Abandoned);
        let canon = tmp.path().join("canonical");
        write_registry(
            &canon,
            &[
                "promoted-already",
                "pending-untouched",
                "building-untouched",
                "blocked-untouched",
                "abandoned-untouched",
            ],
        );

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(
            outcome.advanced.is_empty(),
            "no Proposed target -> no advance; got {:?}",
            outcome.advanced
        );
        assert_eq!(outcome.no_proposed_target.len(), 5);
    }

    #[test]
    fn idempotent_on_already_promoted() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        seed_target(&j, &c, "m4", TargetState::Proposed);
        let canon = tmp.path().join("canonical");
        write_registry(&canon, &["m4"]);

        let first = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(first.advanced.len(), 1);
        let second = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(second.advanced.is_empty());
        assert_eq!(second.no_proposed_target.len(), 1);
    }

    #[test]
    fn missing_registry_is_not_an_error() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let canon = tmp.path().join("missing");
        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.advanced.is_empty());
        assert!(outcome.no_proposed_target.is_empty());
    }

    #[test]
    fn empty_registry_is_not_an_error() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let canon = tmp.path().join("canonical");
        fs::create_dir_all(&canon).unwrap();
        fs::write(canon.join("registry.toml"), "").unwrap();
        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.advanced.is_empty());
    }

    #[test]
    fn malformed_recipe_entries_skip_silently() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        seed_target(&j, &c, "m4", TargetState::Proposed);
        let canon = tmp.path().join("canonical");
        fs::create_dir_all(&canon).unwrap();
        fs::write(
            canon.join("registry.toml"),
            "[registry]\nname = \"t\"\n\n\
             [[recipe]]\npath = \"recipes/m4\"\n\n\
             [[recipe]]\npath = \"not-a-recipes-prefix\"\n\n\
             [[recipe]]\npath = \"recipes/has/slash\"\n\n\
             [[recipe]]\n# no path field at all\n",
        )
        .unwrap();
        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.advanced.len(), 1);
        assert_eq!(outcome.advanced[0].0, "m4");
    }

    #[test]
    fn multiple_closures_each_promoted() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c1 = seed_closure(&j, "stage1");
        let c2 = seed_closure(&j, "stage2");
        let t1 = seed_target(&j, &c1, "m4", TargetState::Proposed);
        let t2 = seed_target(&j, &c2, "m4", TargetState::Proposed);
        let canon = tmp.path().join("canonical");
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.advanced.len(), 2);
        let ids: Vec<&String> = outcome.advanced.iter().map(|(_, id)| id).collect();
        assert!(ids.contains(&&t1));
        assert!(ids.contains(&&t2));
    }
}
