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
//! The reconcile never promotes: only a direct human approval may.
//! A Proposed target whose candidate N-V-R already ships in the
//! canonical tree is auto-abandoned as superseded, one whose candidate
//! was reaped is abandoned, and one whose N-V-R differs (a `redo`
//! awaiting approval) or cannot be read is left Proposed.
//! We deliberately leave the other pre-terminal states (`Pending`,
//! `Building`, `Blocked`) alone -- those signal in-flight or
//! queued work that the runner owns; treating them as candidates
//! for reconciliation would race with the runner.
//!
//! Separately, a heal pass withdraws any `pending` proposal whose
//! target is already `Promoted`. That pairing is never legitimate
//! (the only route to a fresh proposal moves the target out of
//! `Promoted` first), so it is always a false-promote artifact:
//! rows stranded before the NVR gate landed, or any future path
//! that promotes without superseding. The heal runs every startup
//! and is idempotent.

use registry_layout::RegistryLayout;
use std::fs;
use std::io;
use std::path::Path;

use crate::closure::recipe_nvr;
use crate::config::RegistrySet;
use crate::error::Error;
use crate::journal::Journal;
use crate::model::TargetState;
use crate::rows::Target;

/// What [`reconcile_registry_with_targets`] actually did. Surfaced
/// to the caller so the startup log can show each advance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Registry entries with no matching `Proposed` target. Not an
    /// error -- could be a recipe whose target is already
    /// `Promoted` (the common case), a recipe scoped to a closure
    /// the journal hasn't loaded yet, or a recipe that was added
    /// to the registry by hand and was never seeded as a target.
    pub no_proposed_target: Vec<String>,
    /// Proposed targets we left alone: the candidate and canonical
    /// recipes disagree on version+release (a redo awaiting
    /// approval) or one side could not be read (no proof either
    /// way). Each entry is `(name, target_id_str, reason)`.
    pub left_proposed: Vec<(String, String, String)>,
    /// Pending proposals withdrawn because their target was already
    /// `Promoted` -- the false-promote artifact this pass heals,
    /// plus any proposal superseded on a just-promoted target. Each
    /// entry is `(name, proposal_id_str, target_id_str)`.
    pub superseded: Vec<(String, String, String)>,
    /// Proposed targets we auto-abandoned because their candidate recipe
    /// was reaped out from under them (the closure GC removed the
    /// candidate dir while the target stayed `Proposed`, so it can never
    /// advance). Each entry is `(name, target_id_str, reason)`.
    pub abandoned: Vec<(String, String, String)>,
    /// Promotions found mid-commit and resolved. Each entry is
    /// `(target_id_str, outcome)`, where the outcome is the commit that
    /// carried it or the reason it was abandoned.
    pub resumed: Vec<(String, String)>,
}

/// Walk `<canonical_root>/registry.toml`, and for each
/// `[[recipe]] path = "recipes/<name>"` entry, resolve its matching
/// `Proposed` targets. The reconcile NEVER promotes -- only a direct
/// human approval may set a target `promoted`. It only auto-abandons a
/// target that can never advance: its candidate was reaped, or its
/// N-V-R already ships in canonical (obsolete/superseded). A candidate
/// that disagrees with canonical (redo awaiting approval) or an
/// unreadable recipe on either side leaves the target Proposed.
/// Idempotent.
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
    let mut outcome = ReconcileOutcome::default();
    advance_proposed_against_registry(journal, canonical_root, None, None, &mut outcome)?;
    heal_promoted_targets(journal, &mut outcome)?;
    Ok(outcome)
}

/// Finish or abandon every promotion that was mid-commit when designer
/// stopped.
///
/// A promotion writes its intent row, commits, then advances the
/// journal. A crash in the middle leaves the commit in the repository
/// and the targets still `accepted`, and nothing about the tree alone
/// distinguishes that from a coincidence -- which is why this asks two
/// questions, not one:
///
/// - the journal has an intent row, so a human decision was behind it;
/// - the repository has a commit between that row's `head_before` and
///   HEAD whose `Proposal:` trailer names it.
///
/// Both, and the advance finishes. Only the first, and the row is
/// aborted: the target stays `accepted`, which is a state a human can
/// promote again. The trailer alone is deliberately not enough -- a
/// commit message is text anyone with repository access can write, and
/// treating it as proof would make writing one a way to promote.
///
/// Never touches a `Proposed` target, so the "only a direct human
/// interaction may set a target to promoted" invariant is intact: this
/// resolves decisions already made, it does not make one.
pub fn resume_committing_promotions(
    journal: &Journal,
    set: &RegistrySet,
    outcome: &mut ReconcileOutcome,
) -> Result<(), Error> {
    for row in journal.committing_promotions()? {
        let target = row.target_id.as_str().to_string();
        let Some(root) = set.root_by_name(&row.registry) else {
            // The registry is no longer configured, so the commit
            // cannot be checked for. Leave the row alone rather than
            // abandon a promotion that may well have landed.
            outcome.resumed.push((
                target,
                format!(
                    "left open: registry '{}' is not configured on this instance",
                    row.registry
                ),
            ));
            continue;
        };
        match landed(root, &row) {
            Ok(Some(sha)) => {
                journal.finish_promotions(std::slice::from_ref(&row.target_id), Some(&sha))?;
                outcome.resumed.push((target, format!("finished at commit {sha}")));
            }
            // One unreadable registry or vanished head_before must not
            // wedge every later row at every startup.
            Err(e) => outcome.resumed.push((target, format!("left open: {e}"))),
            Ok(None) => {
                journal.abort_promotion(&row.target_id)?;
                outcome.resumed.push((
                    target,
                    "aborted: no commit carries it, so the acceptance still stands".into(),
                ));
            }
        }
    }
    Ok(())
}

/// The commit that carries `row`, if one exists.
fn landed(root: &Path, row: &crate::rows::Promotion) -> Result<Option<String>, Error> {
    let Some(repo) = registry_git::Repo::discover(root).map_err(git_err)? else {
        return Ok(None);
    };
    let from = registry_git::Sha::parse(&row.head_before).map_err(git_err)?;
    let found = repo
        .trailers_between(&from)
        .map_err(git_err)?
        .into_iter()
        .find(|(_, trailers)| {
            trailers
                .iter()
                .any(|(k, v)| k == "Proposal" && v == row.proposal_id.as_str())
        })
        .map(|(sha, _)| sha.to_string());
    Ok(found)
}

fn git_err(e: registry_git::Error) -> Error {
    Error::ConfigInvalid {
        field: "registry.git",
        reason: e.to_string(),
    }
}

/// Reconcile every configured registry against its proposed targets.
/// Each registry's `registry.toml` is compared only against targets
/// whose closure resolves to that registry (a `None` closure registry
/// resolves to the set's default), so a same-name recipe proposed in
/// two registries advances in the right one. The promoted-target heal
/// runs once across all registries.
pub fn reconcile_registry_set(
    journal: &Journal,
    set: &RegistrySet,
) -> Result<ReconcileOutcome, Error> {
    let mut outcome = ReconcileOutcome::default();
    let default = set.default_name();
    for (registry, root) in set.roots() {
        advance_proposed_against_registry(journal, root, Some(registry), default, &mut outcome)?;
    }
    heal_promoted_targets(journal, &mut outcome)?;
    resume_committing_promotions(journal, set, &mut outcome)?;
    Ok(outcome)
}

/// What to do with one `Proposed` target during the registry walk. The
/// reconcile NEVER promotes -- only a direct human approval may set a
/// target `promoted` -- so the only automated actions are abandon or
/// leave.
enum Verdict {
    /// Obsolete -- candidate reaped, or its N-V-R already ships in
    /// canonical. Abandon it (superseding any pending proposal), with a
    /// reason.
    Abandon(String),
    /// Leave Proposed (redo awaiting approval, or an unreadable side),
    /// with a reason for the log.
    Leave(String),
}

/// Walk one registry's `registry.toml` and settle each `Proposed`
/// target of a listed recipe by its [`Verdict`]. When `only_registry` is
/// set, targets are first filtered to those whose closure resolves to
/// it (so the multi-registry sweep doesn't judge a target against the
/// wrong registry's tree). `None` keeps the single-root behaviour --
/// every same-named proposed target is a candidate.
fn advance_proposed_against_registry(
    journal: &Journal,
    canonical_root: &Path,
    only_registry: Option<&str>,
    default_registry: Option<&str>,
    outcome: &mut ReconcileOutcome,
) -> Result<(), Error> {
    let registry_path = canonical_root.join("registry.toml");
    let names = match read_registered_recipe_names(&registry_path)? {
        Some(n) => n,
        None => return Ok(()),
    };

    for name in &names {
        let mut matches = journal.list_targets_by_name_in_state(name, TargetState::Proposed)?;
        if let Some(registry) = only_registry {
            let mut kept = Vec::with_capacity(matches.len());
            for t in matches {
                if target_resolves_to_registry(journal, &t, registry, default_registry)? {
                    kept.push(t);
                }
            }
            matches = kept;
        }
        if matches.is_empty() {
            outcome.no_proposed_target.push(name.clone());
            continue;
        }
        let canonical = recipe_nvr(&canonical_root.recipe_dir(name));
        for target in &matches {
            let verdict = match (&canonical, target.recipe_path.as_deref()) {
                (Err(e), _) => Verdict::Leave(format!("canonical recipe unreadable: {e}")),
                (Ok(_), None) => {
                    Verdict::Leave("target has no candidate recipe_path".to_string())
                }
                (Ok((_, cv, cr)), Some(dir)) => match recipe_nvr(Path::new(dir)) {
                    // The candidate dir was reaped (closure GC) while the
                    // target stayed Proposed; it can never advance, so
                    // self-heal to Abandoned instead of re-logging it every
                    // startup. Only NotFound -- a parse/permission error is
                    // left Proposed (it may be transient or fixable).
                    Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => Verdict::Abandon(
                        "candidate recipe reaped (dir gone); auto-abandoned".to_string(),
                    ),
                    Err(e) => Verdict::Leave(format!("candidate recipe unreadable: {e}")),
                    // The candidate's N-V-R already ships in canonical. This
                    // is NOT proof the operator accepted THIS candidate -- it
                    // may be a coincidental N-V-R match or a seed aliasing the
                    // canonical recipe -- so it must NEVER be promoted. Only a
                    // direct human approval (promote::promote_proposal) may set
                    // a target `promoted`. Auto-abandon it as obsolete instead.
                    Ok((_, v, r)) if v == *cv && r == *cr => Verdict::Abandon(format!(
                        "superseded: canonical already ships {v}-{r}; \
                         auto-abandoned (promotion is human-only)"
                    )),
                    Ok((_, v, r)) => Verdict::Leave(format!(
                        "candidate {v}-{r} vs canonical {cv}-{cr}: redo awaiting approval"
                    )),
                },
            };
            match verdict {
                Verdict::Abandon(reason) => {
                    let withdrawn =
                        journal.obsolete_target_superseding_proposals(&target.id, &reason)?;
                    outcome.abandoned.push((
                        target.name.clone(),
                        target.id.as_str().to_string(),
                        reason,
                    ));
                    for pid in withdrawn {
                        outcome.superseded.push((
                            target.name.clone(),
                            pid.as_str().to_string(),
                            target.id.as_str().to_string(),
                        ));
                    }
                }
                Verdict::Leave(reason) => outcome.left_proposed.push((
                    target.name.clone(),
                    target.id.as_str().to_string(),
                    reason,
                )),
            }
        }
    }
    Ok(())
}

/// True when `target`'s closure resolves to `registry` -- the closure's
/// own `registry` column, or `default_registry` when it has none.
fn target_resolves_to_registry(
    journal: &Journal,
    target: &Target,
    registry: &str,
    default_registry: Option<&str>,
) -> Result<bool, Error> {
    let closure = journal.get_closure(&target.closure_id)?;
    let effective = closure
        .and_then(|c| c.registry)
        .or_else(|| default_registry.map(|s| s.to_string()));
    Ok(effective.as_deref() == Some(registry))
}

/// Heal any pre-existing `Promoted` + `pending` artifacts the per-name
/// advance could not reach (the target is already out of `Proposed`,
/// so the registry walk never inspects it).
fn heal_promoted_targets(
    journal: &Journal,
    outcome: &mut ReconcileOutcome,
) -> Result<(), Error> {
    for (pid, tid, name) in journal.supersede_pending_proposals_on_promoted_targets()? {
        outcome
            .superseded
            .push((name, pid.as_str().to_string(), tid.as_str().to_string()));
    }
    Ok(())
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
        // Any directory structure: the name is the last path component.
        if let Some(name) = registry_layout::entry_name(path_str) {
            names.push(name.to_string());
        }
    }
    Ok(Some(names))
}

/// Convenience wrapper for binary startup paths: runs
/// [`reconcile_registry_with_targets`] and emits a stderr line per
/// auto-abandon / left-proposed / superseded repair. Swallows the
/// result; reconciliation is best-effort at startup and never blocks
/// the binary from running. Returns the number of auto-abandons so
/// callers can decide whether to also log a summary.
///
/// `set` may be empty because not every deployment configures a
/// registry; an empty set is a clean no-op (no reconcile possible, no
/// warning printed). A multi-registry set is swept registry by
/// registry, each against its own proposed targets.
pub fn reconcile_and_log(
    journal: &Journal,
    set: &RegistrySet,
    invocation_tag: &str,
) -> usize {
    if set.is_empty() {
        return 0;
    }
    match reconcile_registry_set(journal, set) {
        Ok(out) => {
            for (name, id, reason) in &out.left_proposed {
                eprintln!(
                    "{invocation_tag}: target {name} ({id}) left proposed: {reason}"
                );
            }
            for (name, id, reason) in &out.abandoned {
                eprintln!(
                    "{invocation_tag}: target {name} ({id}) auto-abandoned: {reason}"
                );
            }
            for (name, pid, tid) in &out.superseded {
                eprintln!(
                    "{invocation_tag}: withdrew superseded proposal {pid} on target {name} ({tid})"
                );
            }
            for (tid, what) in &out.resumed {
                eprintln!("{invocation_tag}: promotion of target {tid} {what}");
            }
            out.abandoned.len()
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
        seed_target_at(j, closure, name, state, &format!("/abs/{name}"))
    }

    fn seed_target_at(
        j: &Journal,
        closure: &ClosureId,
        name: &str,
        state: TargetState,
        recipe_path: &str,
    ) -> String {
        let id = j
            .insert_target(&NewTarget {
                closure_id: closure.clone(),
                name: name.to_string(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(recipe_path.to_string()),
            })
            .unwrap();
        if !matches!(state, TargetState::Pending) {
            j.advance_target_state(&id, state).unwrap();
        }
        id.as_str().to_string()
    }

    /// Write a minimal recipe.toml under `dir` and return `dir`.
    fn write_recipe(dir: &Path, name: &str, version: &str, release: i64) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"),
        )
        .unwrap();
        dir.to_path_buf()
    }

    /// A canonical tree + candidate dir agreeing on NVR, plus a
    /// Proposed target pointing at the candidate: the
    /// demonstrably-landed shape reconcile must advance.
    fn seed_landed(
        tmp: &Path,
        j: &Journal,
        c: &ClosureId,
        canon: &Path,
        name: &str,
    ) -> String {
        write_recipe(&canon.join("recipes").join(name), name, "1.0", 1);
        let cand = write_recipe(&tmp.join("cand").join(name), name, "1.0", 1);
        seed_target_at(j, c, name, TargetState::Proposed, cand.to_str().unwrap())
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

    /// Attach a fresh pending proposal to an existing target and
    /// return its id string.
    fn attach_pending_proposal(j: &Journal, target_id: &str) -> String {
        let tid = crate::id::TargetId::from(target_id);
        let a = j
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: tid.clone(),
                parent_id: None,
                recipe_path: "cand".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.propose_promotion(&crate::rows::NewProposal {
            target_id: tid,
            winning_attempt_id: a,
            rationale: "r".into(),
        })
        .unwrap()
        .as_str()
        .to_string()
    }

    fn proposal_state(j: &Journal, pid: &str) -> crate::model::ProposalState {
        j.get_proposal(&crate::id::ProposalId::from(pid))
            .unwrap()
            .unwrap()
            .state
    }

    #[test]
    fn registry_set_routes_reconcile_per_closure() {
        use crate::config::TestRegistry;
        use crate::model::ClosureState;
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());

        // Two registries both listing "foo", at different canonical NVRs.
        let dev_root = tmp.path().join("dev");
        let staging_root = tmp.path().join("staging");
        write_recipe(&dev_root.join("recipes/foo"), "foo", "1.0", 1);
        write_registry(&dev_root, &["foo"]);
        write_recipe(&staging_root.join("recipes/foo"), "foo", "2.0", 1);
        write_registry(&staging_root, &["foo"]);

        // A dev closure and a staging closure, each with a Proposed
        // "foo" whose candidate matches ITS registry's canonical NVR.
        let c_dev = j
            .insert_closure_with_state(
                &NewClosure { name: "cd".into(), spec_path: String::new() },
                ClosureState::Active,
                None,
                Some("dev"),
            )
            .unwrap();
        let cand_dev = write_recipe(&tmp.path().join("cand/dev/foo"), "foo", "1.0", 1);
        seed_target_at(&j, &c_dev, "foo", TargetState::Proposed, cand_dev.to_str().unwrap());

        let c_stg = j
            .insert_closure_with_state(
                &NewClosure { name: "cs".into(), spec_path: String::new() },
                ClosureState::Active,
                None,
                Some("staging"),
            )
            .unwrap();
        let cand_stg = write_recipe(&tmp.path().join("cand/stg/foo"), "foo", "2.0", 1);
        seed_target_at(&j, &c_stg, "foo", TargetState::Proposed, cand_stg.to_str().unwrap());

        let registries = vec![
            TestRegistry {
                name: "dev".into(),
                root: dev_root.to_str().unwrap().into(),
                ..Default::default()
            },
            TestRegistry {
                name: "staging".into(),
                root: staging_root.to_str().unwrap().into(),
                ..Default::default()
            },
        ];
        let set = crate::config::test_set(&registries, None);

        let outcome = reconcile_registry_set(&j, &set).unwrap();
        // Both auto-abandon as superseded, each against its own registry's
        // tree (candidate N-V-R already ships there). A single shared root
        // would have stranded staging (2.0-1 vs dev's 1.0-1) in
        // left_proposed -- the per-closure filter is what resolves each
        // against the right tree.
        assert_eq!(outcome.abandoned.len(), 2, "{outcome:?}");
        assert!(outcome.left_proposed.is_empty(), "{outcome:?}");
    }

    #[test]
    fn obsoletes_proposed_target_whose_nvr_already_ships() {
        // Candidate N-V-R already ships in canonical. The reconcile must
        // NEVER promote (that reads as human acceptance) -- it auto-abandons
        // the target as obsolete/superseded. Promotion is human-only.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        let tid = seed_landed(tmp.path(), &j, &c, &canon, "m4");
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.abandoned.len(), 1);
        assert_eq!(outcome.abandoned[0].0, "m4");
        assert_eq!(outcome.abandoned[0].1, tid);
        assert!(outcome.abandoned[0].2.contains("superseded"));
        assert!(outcome.no_proposed_target.is_empty());
        assert!(outcome.left_proposed.is_empty());

        let t = j
            .get_target(&crate::id::TargetId::from(tid.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(t.state, TargetState::Abandoned);
    }

    #[test]
    fn redo_target_with_bumped_release_stays_proposed() {
        // The false-promote regression: a redo target carries a
        // release-bumped candidate against a name the registry
        // already lists; reconcile must not promote it out from
        // under its pending proposal.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        write_recipe(&canon.join("recipes").join("m4"), "m4", "1.0", 1);
        let cand = write_recipe(&tmp.path().join("cand").join("m4"), "m4", "1.0", 2);
        let tid = seed_target_at(&j, &c, "m4", TargetState::Proposed, cand.to_str().unwrap());
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.abandoned.is_empty());
        assert_eq!(outcome.left_proposed.len(), 1);
        assert_eq!(outcome.left_proposed[0].0, "m4");
        assert!(
            outcome.left_proposed[0].2.contains("redo awaiting approval"),
            "reason: {}",
            outcome.left_proposed[0].2
        );

        let t = j
            .get_target(&crate::id::TargetId::from(tid.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(t.state, TargetState::Proposed);
    }

    #[test]
    fn registered_names_skip_odd_entries_and_read_absent_or_empty_as_none() {
        let tmp = tempdir().unwrap();
        let reg = tmp.path().join("registry.toml");
        assert_eq!(read_registered_recipe_names(&reg).unwrap(), None);
        fs::write(&reg, "  \n").unwrap();
        assert_eq!(read_registered_recipe_names(&reg).unwrap(), None);
        fs::write(&reg, "[registry]\nname = \"x\"\n").unwrap();
        assert_eq!(read_registered_recipe_names(&reg).unwrap(), Some(vec![]));
        fs::write(
            &reg,
            "[[recipe]]\npath = \"recipes/m4\"\n[[recipe]]\nname = \"nopath\"\n\
             [[recipe]]\npath = \"other/x\"\n[[recipe]]\npath = \"recipes/\"\n\
             [[recipe]]\npath = \"recipes/a/b\"\n",
        )
        .unwrap();
        // Any directory structure: the name is the last path component.
        assert_eq!(
            read_registered_recipe_names(&reg).unwrap(),
            Some(vec!["m4".to_string(), "x".to_string(), "recipes".to_string(), "b".to_string()])
        );
        fs::write(&reg, "[[recipe]\n").unwrap();
        assert!(read_registered_recipe_names(&reg).is_err());
    }

    #[test]
    fn reconcile_and_log_counts_auto_abandons_and_swallows_failures() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        assert_eq!(reconcile_and_log(&j, &RegistrySet::default(), "test"), 0);

        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        write_recipe(&canon.join("recipes").join("bzip2"), "bzip2", "1.0", 1);
        let gone = tmp.path().join("cand").join("bzip2");
        seed_target_at(&j, &c, "bzip2", TargetState::Proposed, gone.to_str().unwrap());
        write_registry(&canon, &["bzip2"]);
        let set = RegistrySet::single("dev", &canon);
        assert_eq!(reconcile_and_log(&j, &set, "test"), 1);
        assert_eq!(reconcile_and_log(&j, &set, "test"), 0, "already abandoned");

        let broken = tmp.path().join("broken");
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("registry.toml"), "[[recipe\n").unwrap();
        assert_eq!(reconcile_and_log(&j, &RegistrySet::single("dev", &broken), "test"), 0);
    }

    #[test]
    fn reaped_candidate_proposed_target_is_auto_abandoned() {
        // The candidate dir was reaped (closure GC) while the target
        // stayed Proposed. It can never advance, so reconcile self-heals
        // it to Abandoned instead of re-logging it every startup.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        write_recipe(&canon.join("recipes").join("bzip2"), "bzip2", "1.0", 1);
        // Candidate path points at a dir that does not exist (reaped).
        let gone = tmp.path().join("cand").join("bzip2");
        let tid =
            seed_target_at(&j, &c, "bzip2", TargetState::Proposed, gone.to_str().unwrap());
        write_registry(&canon, &["bzip2"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.left_proposed.is_empty(), "{outcome:?}");
        assert_eq!(outcome.abandoned.len(), 1);
        assert_eq!(outcome.abandoned[0].0, "bzip2");
        assert!(
            outcome.abandoned[0].2.contains("reaped"),
            "reason: {}",
            outcome.abandoned[0].2
        );

        let t = j
            .get_target(&crate::id::TargetId::from(tid.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(t.state, TargetState::Abandoned);

        // Idempotent: a second pass finds no Proposed target and does
        // not touch the now-Abandoned one.
        let again = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(again.abandoned.is_empty(), "{again:?}");
        assert!(again.left_proposed.is_empty(), "{again:?}");
    }

    #[test]
    fn unreadable_but_present_candidate_stays_proposed() {
        // A candidate whose recipe.toml exists but does not parse is a
        // read error that is NOT NotFound -- leave it Proposed (it may be
        // transient or fixable), do not abandon.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        write_recipe(&canon.join("recipes").join("m4"), "m4", "1.0", 1);
        let cand = tmp.path().join("cand").join("m4");
        fs::create_dir_all(&cand).unwrap();
        fs::write(cand.join("recipe.toml"), "this is not valid toml {{").unwrap();
        let tid = seed_target_at(&j, &c, "m4", TargetState::Proposed, cand.to_str().unwrap());
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.abandoned.is_empty(), "{outcome:?}");
        assert_eq!(outcome.left_proposed.len(), 1);
        assert!(outcome.left_proposed[0].2.contains("unreadable"));

        let t = j
            .get_target(&crate::id::TargetId::from(tid.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(t.state, TargetState::Proposed);
    }

    #[test]
    fn obsoleting_a_target_withdraws_its_pending_proposal() {
        // Auto-abandoning an N-V-R-superseded target must not strand its
        // pending proposal -- the target ends Abandoned (never Promoted)
        // with the proposal Withdrawn.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        let tid = seed_landed(tmp.path(), &j, &c, &canon, "m4");
        let pid = attach_pending_proposal(&j, &tid);
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.abandoned.len(), 1);
        assert_eq!(outcome.superseded.len(), 1);
        assert_eq!(outcome.superseded[0].1, pid);
        assert_eq!(proposal_state(&j, &pid), crate::model::ProposalState::Withdrawn);
        let t = j
            .get_target(&crate::id::TargetId::from(tid.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(t.state, TargetState::Abandoned);
    }

    #[test]
    fn heals_preexisting_promoted_target_with_pending_proposal() {
        // The historical false-promote artifact: a target already
        // Promoted that still carries a pending proposal. No NVR match
        // is needed -- the pairing alone is illegitimate.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let tid = seed_target(&j, &c, "util-linux", TargetState::Promoted);
        let pid = attach_pending_proposal(&j, &tid);
        let canon = tmp.path().join("canonical");
        write_registry(&canon, &["util-linux"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.abandoned.is_empty());
        assert_eq!(outcome.superseded.len(), 1);
        assert_eq!(outcome.superseded[0].0, "util-linux");
        assert_eq!(outcome.superseded[0].1, pid);
        assert_eq!(proposal_state(&j, &pid), crate::model::ProposalState::Withdrawn);
    }

    #[test]
    fn redo_pending_proposal_survives_the_heal_sweep() {
        // A redo sits in Proposed with a live, approvable proposal and
        // a release-bumped candidate. Neither the NVR gate (mismatch)
        // nor the heal sweep (target not promoted) may touch it.
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        write_recipe(&canon.join("recipes").join("m4"), "m4", "1.0", 1);
        let cand = write_recipe(&tmp.path().join("cand").join("m4"), "m4", "1.0", 2);
        let tid = seed_target_at(&j, &c, "m4", TargetState::Proposed, cand.to_str().unwrap());
        let pid = attach_pending_proposal(&j, &tid);
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.superseded.is_empty());
        assert_eq!(outcome.left_proposed.len(), 1);
        assert_eq!(proposal_state(&j, &pid), crate::model::ProposalState::Pending);
    }

    #[test]
    fn unreadable_recipes_leave_or_abandon_by_which_side_is_missing() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        // m4: canonical recipe.toml missing -> no proof either way ->
        // left proposed. zlib: canonical readable but candidate reaped
        // -> can never advance -> auto-abandoned.
        write_recipe(&canon.join("recipes").join("zlib"), "zlib", "1.3", 1);
        seed_target(&j, &c, "m4", TargetState::Proposed); // /abs/m4 missing (canonical too)
        seed_target(&j, &c, "zlib", TargetState::Proposed); // canonical ok, candidate missing
        write_registry(&canon, &["m4", "zlib"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.left_proposed.len(), 1);
        assert_eq!(outcome.left_proposed[0].0, "m4");
        assert_eq!(outcome.abandoned.len(), 1);
        assert_eq!(outcome.abandoned[0].0, "zlib");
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
            outcome.abandoned.is_empty(),
            "no Proposed target -> nothing auto-abandoned; got {:?}",
            outcome.abandoned
        );
        assert_eq!(outcome.no_proposed_target.len(), 5);
    }

    #[test]
    fn idempotent_on_already_obsoleted() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        seed_landed(tmp.path(), &j, &c, &canon, "m4");
        write_registry(&canon, &["m4"]);

        let first = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(first.abandoned.len(), 1);
        let second = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(second.abandoned.is_empty());
        assert_eq!(second.no_proposed_target.len(), 1);
    }

    #[test]
    fn missing_registry_is_not_an_error() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let canon = tmp.path().join("missing");
        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert!(outcome.abandoned.is_empty());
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
        assert!(outcome.abandoned.is_empty());
    }

    #[test]
    fn malformed_recipe_entries_skip_silently() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c = seed_closure(&j, "stage1");
        let canon = tmp.path().join("canonical");
        seed_landed(tmp.path(), &j, &c, &canon, "m4");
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
        assert_eq!(outcome.abandoned.len(), 1);
        assert_eq!(outcome.abandoned[0].0, "m4");
    }

    #[test]
    fn multiple_closures_each_obsoleted() {
        let tmp = tempdir().unwrap();
        let j = open_journal(tmp.path());
        let c1 = seed_closure(&j, "stage1");
        let c2 = seed_closure(&j, "stage2");
        let canon = tmp.path().join("canonical");
        let t1 = seed_landed(tmp.path(), &j, &c1, &canon, "m4");
        let t2 = seed_landed(tmp.path(), &j, &c2, &canon, "m4");
        write_registry(&canon, &["m4"]);

        let outcome = reconcile_registry_with_targets(&j, &canon).unwrap();
        assert_eq!(outcome.abandoned.len(), 2);
        let ids: Vec<&String> = outcome.abandoned.iter().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&&t1));
        assert!(ids.contains(&&t2));
    }

    /// A registry repo with a seed commit, and a journal target that is
    /// accepted with an intent row pointing at it.
    fn committing_fixture(
        dir: &Path,
    ) -> (Journal, PathBuf, crate::id::TargetId, crate::id::ProposalId) {
        let canon = dir.join("recipes/dev");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(canon.join("registry.toml"), "[registry]\n").unwrap();
        for a in [
            vec!["init", "-q", "-b", "main"],
            vec!["add", "-A"],
            vec![
                "-c",
                "user.name=F",
                "-c",
                "user.email=f@x",
                "commit",
                "-qm",
                "seed",
            ],
        ] {
            let out = std::process::Command::new("git")
                .current_dir(&canon)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(&a)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
        let j = open_journal(dir);
        let c = seed_closure(&j, "stage1");
        let t = crate::id::TargetId::from(
            seed_target(&j, &c, "zlib", TargetState::Pending).as_str(),
        );
        let a = j
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "cand".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let p = j
            .propose_promotion(&crate::rows::NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "r".into(),
            })
            .unwrap();
        j.accept_proposal_advancing_target(&p, "auke", None).unwrap();
        (j, canon, t, p)
    }

    fn head_of(canon: &Path) -> String {
        let out = std::process::Command::new("git")
            .current_dir(canon)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit_with_trailer(canon: &Path, trailer: &str) {
        // Each call adds a distinct file, so a test can make several
        // commits without an empty one.
        let marker = canon.join("recipes").join(format!("marker-{trailer:.12}"));
        std::fs::write(&marker, "x\n").unwrap();
        let message = format!("promotion\n\n{trailer}");
        for args in [
            vec!["add", "-A"],
            vec![
                "-c",
                "user.name=F",
                "-c",
                "user.email=f@x",
                "commit",
                "-qm",
                message.as_str(),
            ],
        ] {
            let out = std::process::Command::new("git")
                .current_dir(canon)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(&args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn recovery_finishes_a_promotion_whose_commit_landed() {
        let dir = tempdir().unwrap();
        let (j, canon, t, p) = committing_fixture(dir.path());
        let head = head_of(&canon);
        j.begin_promotions(&[(t.clone(), p.clone())], "dev", &head).unwrap();
        commit_with_trailer(&canon, &format!("Proposal: {}", p.as_str()));

        let set = RegistrySet::single("dev", &canon);
        let mut outcome = ReconcileOutcome::default();
        resume_committing_promotions(&j, &set, &mut outcome).unwrap();

        assert_eq!(outcome.resumed.len(), 1);
        assert!(outcome.resumed[0].1.starts_with("finished at commit"), "{:?}", outcome.resumed);
        assert_eq!(
            j.get_target(&t).unwrap().unwrap().state,
            crate::model::TargetState::Promoted
        );
        let row = j.promotion_for_target(&t).unwrap().unwrap();
        assert_eq!(row.state, crate::model::PromotionState::Committed);
        assert!(row.commit_sha.is_some());
    }

    #[test]
    fn recovery_aborts_a_promotion_no_commit_carries() {
        let dir = tempdir().unwrap();
        let (j, canon, t, p) = committing_fixture(dir.path());
        let head = head_of(&canon);
        j.begin_promotions(&[(t.clone(), p)], "dev", &head).unwrap();
        // Someone else committed on top, but not our promotion.
        commit_with_trailer(&canon, "Some-Other: thing");

        let set = RegistrySet::single("dev", &canon);
        let mut outcome = ReconcileOutcome::default();
        resume_committing_promotions(&j, &set, &mut outcome).unwrap();

        assert!(outcome.resumed[0].1.starts_with("aborted"), "{:?}", outcome.resumed);
        assert_eq!(
            j.get_target(&t).unwrap().unwrap().state,
            crate::model::TargetState::Accepted,
            "the acceptance stands, so a human can promote it again"
        );
        assert_eq!(
            j.promotion_for_target(&t).unwrap().unwrap().state,
            crate::model::PromotionState::Aborted
        );
    }

    #[test]
    fn a_trailer_with_no_intent_row_promotes_nothing() {
        // The invariant: a commit message is text anyone with write
        // access can produce, so it is never on its own proof that a
        // human accepted anything.
        let dir = tempdir().unwrap();
        let (j, canon, t, p) = committing_fixture(dir.path());
        commit_with_trailer(&canon, &format!("Proposal: {}", p.as_str()));

        let set = RegistrySet::single("dev", &canon);
        let mut outcome = ReconcileOutcome::default();
        resume_committing_promotions(&j, &set, &mut outcome).unwrap();

        assert!(outcome.resumed.is_empty(), "nothing to resume: {:?}", outcome.resumed);
        assert_eq!(
            j.get_target(&t).unwrap().unwrap().state,
            crate::model::TargetState::Accepted
        );
    }

    #[test]
    fn an_unreadable_row_is_left_open_and_the_sweep_goes_on() {
        let dir = tempdir().unwrap();
        let (j, canon, t, p) = committing_fixture(dir.path());
        let head = head_of(&canon);
        j.begin_promotions(&[(t.clone(), p.clone())], "dev", &head).unwrap();
        commit_with_trailer(&canon, &format!("Proposal: {}", p.as_str()));

        let c2 = seed_closure(&j, "stage2");
        let t2 = crate::id::TargetId::from(
            seed_target(&j, &c2, "m4", TargetState::Pending).as_str(),
        );
        let a2 = j
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: t2.clone(),
                parent_id: None,
                recipe_path: "cand".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a2, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p2 = j
            .propose_promotion(&crate::rows::NewProposal {
                target_id: t2.clone(),
                winning_attempt_id: a2,
                rationale: "r".into(),
            })
            .unwrap();
        j.accept_proposal_advancing_target(&p2, "auke", None).unwrap();
        j.begin_promotions(&[(t2.clone(), p2)], "dev", &"0".repeat(40)).unwrap();

        let set = RegistrySet::single("dev", &canon);
        let mut outcome = ReconcileOutcome::default();
        resume_committing_promotions(&j, &set, &mut outcome).unwrap();

        let of = |id: &crate::id::TargetId| {
            outcome.resumed.iter().find(|(t, _)| t == id.as_str()).unwrap().1.clone()
        };
        assert!(of(&t2).starts_with("left open:"), "{:?}", outcome.resumed);
        assert!(of(&t).starts_with("finished at commit"), "{:?}", outcome.resumed);
        assert_eq!(
            j.promotion_for_target(&t2).unwrap().unwrap().state,
            crate::model::PromotionState::Committing
        );
        assert_eq!(j.get_target(&t).unwrap().unwrap().state, TargetState::Promoted);
    }

    #[test]
    fn a_head_before_that_is_not_a_sha_is_left_open() {
        let dir = tempdir().unwrap();
        let (j, canon, t, p) = committing_fixture(dir.path());
        j.begin_promotions(&[(t.clone(), p)], "dev", "--output=/tmp/x").unwrap();

        let set = RegistrySet::single("dev", &canon);
        let mut outcome = ReconcileOutcome::default();
        resume_committing_promotions(&j, &set, &mut outcome).unwrap();

        assert!(outcome.resumed[0].1.starts_with("left open:"), "{:?}", outcome.resumed);
        assert_eq!(
            j.promotion_for_target(&t).unwrap().unwrap().state,
            crate::model::PromotionState::Committing
        );
    }

    #[test]
    fn an_unconfigured_registry_leaves_the_promotion_open() {
        // The commit cannot be checked for, and abandoning a promotion
        // that may well have landed is worse than leaving it for a
        // human.
        let dir = tempdir().unwrap();
        let (j, _canon, t, p) = committing_fixture(dir.path());
        j.begin_promotions(&[(t.clone(), p)], "gone", "deadbeef").unwrap();

        let mut outcome = ReconcileOutcome::default();
        resume_committing_promotions(&j, &RegistrySet::default(), &mut outcome).unwrap();

        assert!(outcome.resumed[0].1.contains("not configured"), "{:?}", outcome.resumed);
        assert_eq!(
            j.promotion_for_target(&t).unwrap().unwrap().state,
            crate::model::PromotionState::Committing
        );
    }
}
