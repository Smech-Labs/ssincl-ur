//! Operator-driven promotion of a winning proposal into the
//! canonical recipe tree.
//!
//! The TUI `a` (approve) keybinding for a proposal calls this
//! helper. Steps, in order:
//!
//! 1. Copy the winning attempt's candidate directory into
//!    `<canonical_root>/recipes/<target.name>/` -- replacing the
//!    destination wholesale if it already exists, so stale files
//!    from a prior promotion don't linger.
//! 2. Append a `[[recipe]] path = "recipes/<target.name>"` entry
//!    to `<canonical_root>/registry.toml` if the recipe isn't
//!    already listed.
//! 3. Mark the proposal `approved` in the journal.
//! 4. Advance the target's state to `promoted`.
//!
//! Filesystem failures abort before any journal write; journal
//! failures after the copy leave the canonical tree containing
//! the new content but the proposal still pending -- a retry
//! re-runs both steps idempotently.
//!
//! No `git` calls. The canonical tree may or may not be a
//! git working tree; that's the operator's choice. See
//! `docs/components/designer.md` "Operator-driven promotion".

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::id::ProposalId;
use crate::journal::Journal;
use crate::model::{ProposalState, TargetState};

/// What `promote_proposal` actually did. The TUI uses this to
/// compose its flash line so the operator sees each side effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromoteOutcome {
    pub dest_dir: PathBuf,
    pub files_copied: usize,
    pub registry_updated: bool,
    /// Always true on success -- promote_proposal returns Err
    /// before mutating the journal if any earlier step fails.
    pub proposal_approved: bool,
    /// Always true on success.
    pub target_promoted: bool,
}

/// Promote a proposal into the canonical tree.
///
/// `canonical_root` is the registry directory -- e.g.
/// `data/recipes/dev` -- containing `registry.toml` and a
/// `recipes/` subtree. Relative paths are resolved against the
/// caller's cwd, matching the rest of designer's config.
pub fn promote_proposal(
    journal: &Journal,
    canonical_root: &Path,
    proposal_id: &ProposalId,
    decided_by: &str,
    note: Option<&str>,
) -> Result<PromoteOutcome, Error> {
    let proposal = journal.get_proposal(proposal_id)?.ok_or_else(|| {
        Error::NotImplemented("promote: proposal not found")
    })?;
    if !matches!(proposal.state, ProposalState::Pending) {
        return Err(Error::ConfigInvalid {
            field: "proposal.state",
            reason: format!(
                "promote: proposal is already {}; only pending proposals can be promoted",
                proposal.state.as_str()
            ),
        });
    }
    let target = journal.get_target(&proposal.target_id)?.ok_or_else(|| {
        Error::NotImplemented("promote: proposal target row missing")
    })?;
    let attempt = journal
        .get_attempt(&proposal.winning_attempt_id)?
        .ok_or_else(|| {
            Error::NotImplemented("promote: winning attempt row missing")
        })?;

    if !canonical_root.is_dir() {
        return Err(Error::ConfigInvalid {
            field: "canonical_recipes_root",
            reason: format!(
                "promote: canonical recipes root {} does not exist or is not a directory",
                canonical_root.display()
            ),
        });
    }
    let candidate_dir = PathBuf::from(&attempt.recipe_path);
    if !candidate_dir.is_dir() {
        return Err(Error::ConfigInvalid {
            field: "attempt.recipe_path",
            reason: format!(
                "promote: winning attempt's recipe_path {} is not a directory",
                candidate_dir.display()
            ),
        });
    }
    let dest_dir = canonical_root.join("recipes").join(&target.name);
    let files_copied = copy_recipe_tree(&candidate_dir, &dest_dir)?;
    let registry_updated =
        ensure_registry_entry(&canonical_root.join("registry.toml"), &target.name)?;

    journal.decide_proposal(proposal_id, ProposalState::Approved, decided_by, note)?;
    journal.advance_target_state(&proposal.target_id, TargetState::Promoted)?;

    Ok(PromoteOutcome {
        dest_dir,
        files_copied,
        registry_updated,
        proposal_approved: true,
        target_promoted: true,
    })
}

/// Replace `dest` with the contents of `src`. The destination is
/// removed first so stale files from a prior promotion never
/// outlive a fresh one. Returns the number of regular files
/// written (directories don't count).
fn copy_recipe_tree(src: &Path, dest: &Path) -> Result<usize, Error> {
    // Reasonable safeguard: the candidate directory's recipe.toml
    // must exist. Empty dirs aren't a recipe.
    if !src.join("recipe.toml").is_file() {
        return Err(Error::ConfigInvalid {
            field: "attempt.recipe_path",
            reason: format!(
                "promote: candidate {} has no recipe.toml; refusing to copy",
                src.display()
            ),
        });
    }
    if dest.exists() {
        fs::remove_dir_all(dest).map_err(io_err("remove_dir_all dest", dest))?;
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(io_err("create_dir_all parent", parent))?;
    }
    let mut count = 0;
    copy_dir_recursive(src, dest, &mut count)?;
    Ok(count)
}

fn copy_dir_recursive(src: &Path, dest: &Path, count: &mut usize) -> Result<(), Error> {
    fs::create_dir_all(dest).map_err(io_err("create_dir_all", dest))?;
    for entry in fs::read_dir(src).map_err(io_err("read_dir", src))? {
        let entry = entry.map_err(io_err("read_dir entry", src))?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        let ft = entry.file_type().map_err(io_err("file_type", &from))?;
        if ft.is_dir() {
            copy_dir_recursive(&from, &to, count)?;
        } else if ft.is_file() {
            fs::copy(&from, &to).map_err(io_err("copy", &from))?;
            *count += 1;
        }
        // Symlinks under candidate dirs would be surprising; skip
        // them silently rather than dereferencing a possibly
        // out-of-tree target.
    }
    Ok(())
}

/// Append a `[[recipe]] path = "recipes/<name>"` block to
/// `registry.toml` if the recipe isn't already listed. Returns
/// `true` when the registry was actually rewritten.
fn ensure_registry_entry(registry: &Path, name: &str) -> Result<bool, Error> {
    let existing = match fs::read_to_string(registry) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(io_err("read registry.toml", registry)(e)),
    };
    let needle = format!("path = \"recipes/{name}\"");
    if existing.contains(&needle) {
        return Ok(false);
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() && !updated.ends_with("\n\n") {
        updated.push('\n');
    }
    updated.push_str("[[recipe]]\n");
    updated.push_str(&format!("path = \"recipes/{name}\"\n"));
    fs::write(registry, updated).map_err(io_err("write registry.toml", registry))?;
    Ok(true)
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> Error + 'a {
    move |e| Error::ConfigInvalid {
        field: "promote.io",
        reason: format!("{op} {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{AttemptId, ClosureId, TargetId};
    use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};

    fn write_candidate(root: &Path, name: &str) -> PathBuf {
        let dir = root.join("candidates").join(name).join("01XXX");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\n"),
        )
        .unwrap();
        fs::write(dir.join("sources.toml"), "sources = []\n").unwrap();
        fs::create_dir_all(dir.join("patches")).unwrap();
        fs::write(dir.join("patches/series"), "fix-1.patch\n").unwrap();
        fs::write(dir.join("patches/fix-1.patch"), "--- a/x\n+++ b/x\n").unwrap();
        dir
    }

    fn seed_journal(
        j: &Journal,
        target_name: &str,
        candidate_path: &Path,
    ) -> (ProposalId, TargetId, AttemptId, ClosureId) {
        let c = j
            .insert_closure(&NewClosure {
                name: "stage1".into(),
                spec_path: "/tmp/s.toml".into(),
            })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: target_name.into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(candidate_path.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: candidate_path.to_str().unwrap().into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a.clone(),
                rationale: "clean pass".into(),
            })
            .unwrap();
        (p, t, a, c)
    }

    fn setup_canonical_root(root: &Path) -> PathBuf {
        let canon = root.join("recipes/dev");
        fs::create_dir_all(canon.join("recipes")).unwrap();
        fs::write(canon.join("registry.toml"), "[registry]\nname = \"dev\"\n").unwrap();
        canon
    }

    #[test]
    fn promote_copies_candidate_into_canonical_and_marks_state() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");

        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        let outcome = promote_proposal(&j, &canon, &pid, "tui", Some("LGTM")).unwrap();

        // Outcome reports work done.
        assert_eq!(outcome.dest_dir, canon.join("recipes/m4"));
        assert!(outcome.proposal_approved);
        assert!(outcome.target_promoted);
        assert!(outcome.registry_updated);
        // Recipe + sources + patches/series + patches/fix-1.patch.
        assert_eq!(outcome.files_copied, 4);

        // Canonical tree mirrors the candidate.
        assert!(canon.join("recipes/m4/recipe.toml").is_file());
        assert!(canon.join("recipes/m4/sources.toml").is_file());
        assert!(canon.join("recipes/m4/patches/series").is_file());
        assert!(canon.join("recipes/m4/patches/fix-1.patch").is_file());

        // Registry now lists the recipe.
        let reg = fs::read_to_string(canon.join("registry.toml")).unwrap();
        assert!(reg.contains("path = \"recipes/m4\""), "registry was:\n{reg}");

        // Journal state advanced.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Approved
        );
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn promote_replaces_existing_canonical_recipe() {
        // A canonical hello/ already exists with stale content; a
        // promoted candidate should wipe it before copy so nothing
        // lingers.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let prior = canon.join("recipes/hello");
        fs::create_dir_all(&prior).unwrap();
        fs::write(prior.join("recipe.toml"), "OLD\n").unwrap();
        fs::write(prior.join("STALE_LEFTOVER"), "garbage\n").unwrap();

        let candidate = write_candidate(tmp.path(), "hello");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "hello", &candidate);

        promote_proposal(&j, &canon, &pid, "tui", None).unwrap();

        // Stale file is gone; new recipe.toml is from the candidate.
        assert!(!prior.join("STALE_LEFTOVER").exists());
        let r = fs::read_to_string(prior.join("recipe.toml")).unwrap();
        assert!(r.contains("name = \"hello\""));
        assert!(!r.contains("OLD"));
    }

    #[test]
    fn promote_is_idempotent_on_registry_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        // Pre-populate registry.toml with the entry; promote should
        // detect it and not duplicate.
        fs::write(
            canon.join("registry.toml"),
            "[registry]\nname = \"dev\"\n\n[[recipe]]\npath = \"recipes/m4\"\n",
        )
        .unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        let outcome = promote_proposal(&j, &canon, &pid, "tui", None).unwrap();
        assert!(!outcome.registry_updated, "should not have rewritten registry");

        let reg = fs::read_to_string(canon.join("registry.toml")).unwrap();
        // Exactly one occurrence of the path entry.
        assert_eq!(reg.matches("path = \"recipes/m4\"").count(), 1);
    }

    #[test]
    fn promote_rejects_non_pending_proposal() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        // Decide it out-of-band so promote sees a non-pending row.
        j.decide_proposal(&pid, ProposalState::Withdrawn, "test", None).unwrap();

        let err = promote_proposal(&j, &canon, &pid, "tui", None).unwrap_err();
        match err {
            Error::ConfigInvalid { reason, .. } => {
                assert!(reason.contains("already withdrawn"), "got: {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn promote_fails_loudly_when_canonical_root_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        let bogus = tmp.path().join("does-not-exist");
        let err = promote_proposal(&j, &bogus, &pid, "tui", None).unwrap_err();
        match err {
            Error::ConfigInvalid { reason, .. } => {
                assert!(reason.contains("does not exist"), "got: {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        // Journal is untouched on filesystem failure.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Pending
        );
        assert_ne!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn promote_fails_when_candidate_has_no_recipe_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let empty = tmp.path().join("candidates/empty/01YYY");
        fs::create_dir_all(&empty).unwrap();
        // No recipe.toml -- this should bounce.

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "empty", &empty);
        let err = promote_proposal(&j, &canon, &pid, "tui", None).unwrap_err();
        match err {
            Error::ConfigInvalid { reason, .. } => {
                assert!(reason.contains("no recipe.toml"), "got: {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
