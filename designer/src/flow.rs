//! Operator-decision side-effects shared by every surface that
//! decides: the designer HTTP API and designer-mcp.
//!
//! Accepting a seed suggestion is more than flipping
//! `seed_suggestions.state`. The full choreography is:
//!
//! 1. Mark the suggestion accepted (or accept-force for an
//!    auto-curation override).
//! 2. Resolve the parent target ("X") via the suggestion's
//!    `source_attempt_id`, if any.
//! 3. **Recipe mutation on X.** If X has a `recipe_path` and we
//!    have a `DataDirs` handle, clone the recipe into a fresh
//!    candidate dir with the suggestion's name appended to
//!    `[build_deps].needed`; point the target row at the new dir;
//!    return X to `Building` (unless it's in a terminal state).
//! 4. **Auto-seed Y.** Insert a fresh `pending` target with the
//!    suggestion's name into X's closure (or into the closure the
//!    suggestion explicitly carried, for load-time auto-seeds).
//!    Refuses to seed into a terminal closure; dedups against
//!    existing targets of the same name.
//! 5. **Open a WaitingOnTarget block from X to Y** so the runner
//!    doesn't re-dispatch X before Y has been built.
//!
//! Every step is best-effort: failure of a later step does not
//! roll back an earlier one (the accept itself is durable on
//! step 1). Skip reasons are returned in the [`AcceptOutcome`] so
//! callers can surface them to operators verbatim.
//!
//! Wake is **not** done here -- callers handle that themselves
//! once they know whether the journal-side work mattered.

use crate::error::Error;
use crate::id::{BlockId, SuggestionId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::{BlockKind, ClosureState, TargetState};
use crate::rows::{NewBlock, NewTarget, SeedSuggestion};

/// Result of [`apply_accept`]: the accepted suggestion row plus
/// every side effect we managed to perform, plus skip reasons for
/// the ones we couldn't.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptOutcome {
    /// The suggestion row after the accept.
    pub suggestion: SeedSuggestion,
    /// X's id if we mutated its recipe; None otherwise.
    pub target_mutated_id: Option<TargetId>,
    /// New candidate dir absolute path, populated when we mutated.
    pub new_recipe_path: Option<String>,
    /// X's final state after retry_target + (possibly) open_block.
    pub new_target_state: Option<TargetState>,
    /// Why mutation was skipped; None when mutation happened.
    pub mutation_skipped_reason: Option<&'static str>,
    /// Y's id (the freshly-seeded pending target) if seeding ran.
    pub seeded_target_id: Option<TargetId>,
    /// Why auto-seed was skipped; None when seeding happened.
    pub seed_skipped_reason: Option<&'static str>,
    /// Block id when we opened a WaitingOnTarget; None otherwise.
    pub waiting_block_id: Option<BlockId>,
    /// Why the wait-block was skipped; None when it was opened.
    pub wait_skipped_reason: Option<String>,
}

/// Run the post-accept side-effect choreography. `dirs` may be
/// `None` (the recipe-mutation step then skips with a documented
/// reason rather than erroring). `force = true` permits overriding
/// an auto-curation rejection; strict accept refuses
/// already-rejected rows.
pub fn apply_accept(
    journal: &Journal,
    dirs: Option<&DataDirs>,
    id: &SuggestionId,
    decided_by: &str,
    note: Option<&str>,
    force: bool,
) -> Result<AcceptOutcome, Error> {
    let after = if force {
        journal.accept_suggestion_force(id, decided_by, note)?
    } else {
        journal.accept_suggestion(id, decided_by, note)?
    };

    let parent_target = match after.source_attempt_id.as_ref() {
        Some(attempt_id) => match journal.get_attempt(attempt_id)? {
            Some(attempt) => journal.get_target(&attempt.target_id)?,
            None => None,
        },
        None => None,
    };

    let mut target_mutated_id: Option<TargetId> = None;
    let mut new_recipe_path: Option<String> = None;
    let mut new_target_state: Option<TargetState> = None;
    let mut mutation_skipped_reason: Option<&'static str> = None;
    let mut seeded_target_id: Option<TargetId> = None;
    let mut seed_skipped_reason: Option<&'static str> = None;

    'mutate: {
        let Some(target) = parent_target.as_ref() else {
            mutation_skipped_reason =
                Some("suggestion has no resolvable source target; nothing to mutate");
            break 'mutate;
        };
        let Some(current_recipe_path) = target.recipe_path.clone() else {
            mutation_skipped_reason = Some("target has no recipe_path; cannot mutate");
            break 'mutate;
        };
        let Some(dirs) = dirs else {
            mutation_skipped_reason =
                Some("caller did not supply a data dir; cannot mutate");
            break 'mutate;
        };
        let new_dir = crate::recipe_gen::add_build_dep(
            dirs,
            std::path::Path::new(&current_recipe_path),
            &target.name,
            &after.name,
        )?;
        let new_path_str = new_dir.display().to_string();
        journal.conn().execute(
            "UPDATE targets SET recipe_path = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![
                &new_path_str,
                &crate::journal::now_rfc3339_public(),
                &target.id
            ],
        )?;
        target_mutated_id = Some(target.id.clone());
        new_recipe_path = Some(new_path_str);
        if !matches!(target.state, TargetState::Promoted | TargetState::Abandoned) {
            journal.retry_target(&target.id, decided_by)?;
            // retry_target lands Pending now (Building would
            // strand the target -- the runner's pickup query
            // only sees Pending).
            new_target_state = Some(TargetState::Pending);
        } else {
            new_target_state = Some(target.state);
        }
    }

    'seed: {
        let closure_id = match (after.closure_id.as_ref(), parent_target.as_ref()) {
            (Some(c), _) => c.clone(),
            (None, Some(t)) => t.closure_id.clone(),
            (None, None) => {
                seed_skipped_reason =
                    Some("no parent target or closure_id; cannot infer closure for auto-seed");
                break 'seed;
            }
        };
        match journal.get_closure(&closure_id)? {
            Some(c) if matches!(c.state, ClosureState::Abandoned | ClosureState::Completed) => {
                seed_skipped_reason =
                    Some("parent closure is in terminal state; refusing to auto-seed");
                break 'seed;
            }
            None => {
                seed_skipped_reason = Some("parent target's closure no longer exists");
                break 'seed;
            }
            Some(_) => {}
        }
        if journal.target_name_exists_in_closure(&closure_id, &after.name)? {
            seed_skipped_reason =
                Some("target by this name already exists in the closure");
            break 'seed;
        }
        let new_target = NewTarget {
            closure_id,
            name: after.name.clone(),
            upstream: format!(
                "(auto-seeded from suggestion {}; no upstream URL yet)",
                after.id.as_str()
            ),
            topo_rank: 0,
            recipe_path: None,
        };
        let seeded_id = journal.insert_target(&new_target)?;
        // Designer's own dep-expansion put this target here, not a
        // human author or an upstream bump. The consumer that needed
        // the dep is the whole reason it exists -- carry it, so the
        // proposal reads "Dep of gnutls" and not just "Dep".
        let attribution = match parent_target.as_ref() {
            Some(t) => crate::model::Attribution::new(
                crate::model::Origin::Converger,
                format!("of {}", t.name),
            ),
            None => crate::model::Attribution::of(crate::model::Origin::Converger),
        };
        journal.set_target_attribution(&seeded_id, &attribution)?;
        seeded_target_id = Some(seeded_id);
    }

    let mut waiting_block_id: Option<BlockId> = None;
    let mut wait_skipped_reason: Option<String> = None;
    'wait: {
        let Some(seeded_id) = seeded_target_id.as_ref() else {
            wait_skipped_reason =
                Some("no auto-seeded target; nothing to wait on".to_string());
            break 'wait;
        };
        let Some(parent) = parent_target.as_ref() else {
            wait_skipped_reason = Some("no parent target".to_string());
            break 'wait;
        };
        let x_now = match journal.get_target(&parent.id)? {
            Some(x) => x,
            None => {
                wait_skipped_reason = Some("parent target disappeared".to_string());
                break 'wait;
            }
        };
        if matches!(x_now.state, TargetState::Promoted | TargetState::Abandoned) {
            wait_skipped_reason = Some(format!(
                "parent target is in terminal state {:?}; no point waiting",
                x_now.state.as_str()
            ));
            break 'wait;
        }
        if let Some(y_row) = journal.get_target(seeded_id)? {
            if matches!(
                y_row.state,
                TargetState::Proposed | TargetState::Promoted | TargetState::Abandoned
            ) {
                wait_skipped_reason = Some(format!(
                    "dep target already in state {:?}; no point waiting",
                    y_row.state.as_str()
                ));
                break 'wait;
            }
        }
        if x_now.state == TargetState::Blocked {
            wait_skipped_reason = Some(
                "parent target already has an open block; resolve it before re-accepting"
                    .to_string(),
            );
            break 'wait;
        }
        match journal.open_block(&NewBlock {
            target_id: Some(x_now.id.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: format!("auto-waiting on freshly-seeded target {:?}", after.name),
            detail: format!(
                "suggestion {} accepted by {}; recipe was mutated to add {} to build_deps.needed",
                after.id.as_str(),
                decided_by,
                after.name,
            ),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: Some(seeded_id.clone()),
        }) {
            Ok(bid) => {
                waiting_block_id = Some(bid);
                // open_block put X into Blocked; correct the value
                // we reported from retry_target above.
                new_target_state = Some(TargetState::Blocked);
            }
            Err(e) => {
                wait_skipped_reason = Some(format!("open WaitingOnTarget: {e}"));
            }
        }
    }

    Ok(AcceptOutcome {
        suggestion: after,
        target_mutated_id,
        new_recipe_path,
        new_target_state,
        mutation_skipped_reason,
        seeded_target_id,
        seed_skipped_reason,
        waiting_block_id,
        wait_skipped_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::AttemptId;
    use crate::model::{
        AttemptVerdict, SuggestionConfidence, SuggestionSource, SuggestionState,
    };
    use crate::rows::{NewAttempt, NewClosure, NewSeedSuggestion};

    fn open() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn seed_closure(j: &Journal, name: &str) -> crate::id::ClosureId {
        j.insert_closure(&NewClosure {
            name: name.into(),
            spec_path: format!("/tmp/{name}/closure.toml"),
        })
        .unwrap()
    }

    fn seed_target_with_recipe(
        j: &Journal,
        c: &crate::id::ClosureId,
        name: &str,
        recipe_path: Option<&str>,
    ) -> crate::id::TargetId {
        j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: name.into(),
            upstream: format!("https://example.com/{name}.tar.gz"),
            topo_rank: 0,
            recipe_path: recipe_path.map(String::from),
        })
        .unwrap()
    }

    fn seed_attempt(
        j: &Journal,
        t: &crate::id::TargetId,
        recipe_path: &str,
    ) -> AttemptId {
        let id = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: recipe_path.into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: Some("default".into()),
            })
            .unwrap();
        j.attempt_finish(&id, AttemptVerdict::FailCompile, None, None)
            .unwrap();
        id
    }

    fn seed_suggestion(
        j: &Journal,
        name: &str,
        attempt: Option<AttemptId>,
    ) -> SuggestionId {
        j.insert_suggestion(&NewSeedSuggestion {
            name: name.into(),
            detail: format!("auto-discovered from {name}"),
            source_kind: SuggestionSource::ClosureExpand,
            source_attempt_id: attempt,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        })
        .unwrap()
    }

    /// Plant a real recipe directory in a tempdir so add_build_dep
    /// can clone it. Returns the absolute path.
    fn write_minimal_recipe(root: &std::path::Path, name: &str) -> std::path::PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n\
                 [[source]]\nname = \"main\"\nurl = \"https://example.com/{name}.tar.gz\"\nsha256 = \"{}\"\n\n\
                 [build_deps]\nneeded = []\n",
                "a".repeat(64),
            ),
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        dir
    }

    #[test]
    fn apply_accept_without_data_dir_skips_mutation_but_seeds_target() {
        let j = open();
        let c = seed_closure(&j, "stage1");
        let x = seed_target_with_recipe(&j, &c, "m4", Some("/abs/m4"));
        let a = seed_attempt(&j, &x, "/abs/m4");
        let sid = seed_suggestion(&j, "readline", Some(a));

        let out = apply_accept(&j, None, &sid, "tui", None, false).unwrap();

        assert_eq!(out.suggestion.state, SuggestionState::Accepted);
        assert!(out.target_mutated_id.is_none());
        assert_eq!(
            out.mutation_skipped_reason,
            Some("caller did not supply a data dir; cannot mutate")
        );
        // Seed step still ran (it doesn't need a data dir).
        let new_y = out.seeded_target_id.as_ref().expect("Y target seeded");
        let y_row = j.get_target(new_y).unwrap().unwrap();
        assert_eq!(y_row.name, "readline");
        assert_eq!(y_row.closure_id, c);
        // Wait-block step ran too (X is in pending/building, not terminal).
        assert!(out.waiting_block_id.is_some(),
            "wait skipped reason: {:?}", out.wait_skipped_reason);
    }

    #[test]
    fn apply_accept_with_data_dir_mutates_recipe_and_opens_wait_block() {
        let j = open();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();

        // Plant a real recipe so add_build_dep has something to clone.
        let recipe_root = tmp.path().join("recipes-src");
        std::fs::create_dir_all(&recipe_root).unwrap();
        let recipe_dir = write_minimal_recipe(&recipe_root, "m4");

        let c = seed_closure(&j, "stage1");
        let x = seed_target_with_recipe(&j, &c, "m4", Some(recipe_dir.to_str().unwrap()));
        let a = seed_attempt(&j, &x, recipe_dir.to_str().unwrap());
        let sid = seed_suggestion(&j, "readline", Some(a));

        let out = apply_accept(&j, Some(&dirs), &sid, "tui", Some("ok"), false).unwrap();

        assert!(out.mutation_skipped_reason.is_none(),
            "got {:?}", out.mutation_skipped_reason);
        assert_eq!(out.target_mutated_id.as_ref(), Some(&x));
        let new_path = out.new_recipe_path.as_deref().expect("new recipe path");
        assert!(std::path::Path::new(new_path).exists(),
            "new candidate dir missing at {new_path}");
        // Recipe inside the new dir lists readline as a build_dep.
        let toml_text = std::fs::read_to_string(
            std::path::Path::new(new_path).join("recipe.toml"),
        ).unwrap();
        assert!(toml_text.contains("readline"));

        // Wait-block path: X ends up Blocked, waiting on Y.
        let y = out.seeded_target_id.as_ref().expect("Y target seeded");
        assert!(out.waiting_block_id.is_some());
        assert_eq!(out.new_target_state, Some(TargetState::Blocked));
        let block = j.get_block(out.waiting_block_id.as_ref().unwrap()).unwrap().unwrap();
        assert_eq!(block.waiting_for_target_id.as_ref(), Some(y));
    }

    #[test]
    fn apply_accept_without_parent_attempt_skips_mutation_and_no_wait() {
        let j = open();
        let c = seed_closure(&j, "stage1");
        // Suggestion carries explicit closure_id but no source_attempt.
        let sid = j.insert_suggestion(&NewSeedSuggestion {
            name: "openssl".into(),
            detail: "operator typed".into(),
            source_kind: SuggestionSource::Operator,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: Some(c.clone()),
            derived_from_rule_id: None,
        }).unwrap();

        let out = apply_accept(&j, None, &sid, "tui", None, false).unwrap();
        assert!(out.target_mutated_id.is_none());
        assert!(out.seeded_target_id.is_some(),
            "should still seed even without a parent attempt");
        assert!(out.waiting_block_id.is_none());
        assert_eq!(out.wait_skipped_reason.as_deref(), Some("no parent target"));
    }

    #[test]
    fn apply_accept_terminal_closure_skips_seed() {
        let j = open();
        let c = seed_closure(&j, "stage1");
        j.set_closure_state(
            "stage1",
            ClosureState::Abandoned,
            &[ClosureState::Active],
            Some("done"),
        ).unwrap();
        let sid = j.insert_suggestion(&NewSeedSuggestion {
            name: "openssl".into(),
            detail: "operator".into(),
            source_kind: SuggestionSource::Operator,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: Some(c),
            derived_from_rule_id: None,
        }).unwrap();
        let out = apply_accept(&j, None, &sid, "tui", None, false).unwrap();
        assert!(out.seeded_target_id.is_none());
        assert_eq!(
            out.seed_skipped_reason,
            Some("parent closure is in terminal state; refusing to auto-seed"),
        );
    }

    #[test]
    fn apply_accept_dedups_existing_target_name() {
        let j = open();
        let c = seed_closure(&j, "stage1");
        // readline already a target in this closure.
        let _y = seed_target_with_recipe(&j, &c, "readline", None);
        let sid = j.insert_suggestion(&NewSeedSuggestion {
            name: "readline".into(),
            detail: "manifest scan".into(),
            source_kind: SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: Some(c),
            derived_from_rule_id: None,
        }).unwrap();
        let out = apply_accept(&j, None, &sid, "tui", None, false).unwrap();
        assert!(out.seeded_target_id.is_none());
        assert_eq!(
            out.seed_skipped_reason,
            Some("target by this name already exists in the closure"),
        );
    }

    #[test]
    fn apply_accept_force_overrides_auto_curation_rejection() {
        let j = open();
        let _ = j.insert_curation_rule(&crate::rows::NewCurationRule {
            slug: "deny-qt".into(),
            kind: crate::model::CurationRuleKind::Deny,
            match_type: crate::model::CurationMatchType::Prefix,
            pattern: "qt".into(),
            reason: "no qt".into(),
            created_by: "auke".into(),
        }).unwrap();
        let c = seed_closure(&j, "stage1");
        let sid = j.insert_suggestion(&NewSeedSuggestion {
            name: "qtbase".into(),
            detail: "ignore the rule please".into(),
            source_kind: SuggestionSource::Operator,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: Some(c.clone()),
            derived_from_rule_id: None,
        }).unwrap();
        // Inserted as rejected by the rule.
        let before = j.get_suggestion(&sid).unwrap().unwrap();
        assert_eq!(before.state, SuggestionState::Rejected);

        // Strict accept refuses; force succeeds.
        assert!(apply_accept(&j, None, &sid, "tui", None, false).is_err());
        let out = apply_accept(&j, None, &sid, "tui", Some("exception"), true).unwrap();
        assert_eq!(out.suggestion.state, SuggestionState::Accepted);
        assert!(out.seeded_target_id.is_some());
    }
}
