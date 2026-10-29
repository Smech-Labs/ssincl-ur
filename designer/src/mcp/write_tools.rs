//! Decide-class and control tools: proposal and block decisions, closure and target state, attempt replay.

use serde_json::{Value, json};

use crate::id::{BlockId, ProposalId, TargetId};
use crate::model::ClosureState;

use super::{Context, arg_string, closure_json, opt_arg_string, target_json, wake_designer_if_configured};

pub(super) fn tool_proposal_decide(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decision = arg_string(args, "decision")?;
    let decided_by = arg_string(args, "decided_by")?;
    let note = opt_arg_string(args, "note");
    let id = ProposalId::from(id_str.as_str());
    let verb = crate::decision::ProposalVerb::parse(&decision).map_err(|e| e.to_string())?;

    // Promotion is human-only (RBAC Curator over designer-api); MCP carries no caller identity.
    if verb == crate::decision::ProposalVerb::Approve {
        return Err(
            "approve refused: promoting a proposal into the canonical recipe tree is a \
             human-only action and is not available over MCP. Approve through the dispatch-web \
             approval surface (RBAC Curator). Agents may only 'reject' or 'withdraw'."
                .to_string(),
        );
    }

    // No shared cache: reject/withdraw never walk a stage repo.
    let out = crate::decision::decide_proposal(
        &ctx.decision_ctx(),
        &id,
        verb,
        &decided_by,
        note.as_deref(),
        None,
        &mut Default::default(),
    )
    .map_err(|e| e.to_string())?;
    let after = &out.proposal;
    Ok(json!({
        "id": after.id,
        "state": after.state.as_str(),
        "target_id": after.target_id,
        "decided_at": after.decided_at,
        "decided_by": after.decided_by,
        "decision_note": after.decision_note,
        "designer_woken": out.designer_woken,
        // A withdrawal can undo an acceptance or strand a promoted dependent; say so.
        "reopened_dependents": out.cascade.as_ref().map(|c| c.reopened.clone()).unwrap_or_default(),
        "reverted_dependents": out.cascade.as_ref().map(|c| c.reverted.clone()).unwrap_or_default(),
        "stale_promoted_dependents":
            out.cascade.as_ref().map(|c| c.stale_promoted.clone()).unwrap_or_default(),
    }))
}

pub(super) fn tool_block_resolve(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let instruction = arg_string(args, "instruction")?;
    let resolved_by = arg_string(args, "resolved_by")?;
    let id = BlockId::from(id_str.as_str());

    let parsed = match instruction.as_str() {
        "retry" => crate::decision::BlockInstruction::Retry,
        "try_mutation" => {
            let mutation = opt_arg_string(args, "mutation")
                .ok_or_else(|| "instruction 'try_mutation' requires a `mutation` arg".to_string())?;
            crate::decision::BlockInstruction::TryMutation { mutation }
        }
        "abandon" => {
            let reason = opt_arg_string(args, "reason")
                .ok_or_else(|| "instruction 'abandon' requires a `reason` arg".to_string())?;
            crate::decision::BlockInstruction::Abandon { reason }
        }
        other => {
            return Err(format!(
                "instruction must be one of 'retry' / 'try_mutation' / 'abandon'; got {other:?}"
            ));
        }
    };
    let out = crate::decision::resolve_block(&ctx.decision_ctx(), &id, parsed, &resolved_by)
        .map_err(|e| e.to_string())?;
    let after = &out.block;
    let target_after = out.target_snapshot.as_ref().map(|t| {
        json!({
            "id": t.id,
            "name": t.name,
            "state": t.state.as_str(),
        })
    });
    Ok(json!({
        "id": after.id,
        "state": after.state.as_str(),
        "target_id": after.target_id,
        "resolved_at": after.resolved_at,
        "resolved_by": after.resolved_by,
        "resolution": after.resolution,
        "target_snapshot": target_after,
        "designer_woken": out.designer_woken,
    }))
}

pub(super) fn tool_closure_create(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let paused = args.get("paused").and_then(Value::as_bool).unwrap_or(true);
    let note = opt_arg_string(args, "note");
    let registry = opt_arg_string(args, "registry");

    let known: Vec<&str> = ctx.registry_set.roots().map(|(n, _)| n).collect();
    match &registry {
        Some(r) if !ctx.registry_set.contains(r) => {
            return Err(format!(
                "registry {r:?} is not configured on this server (known: {known:?}); \
                 create it in the dispatcher topology, or omit `registry` to use the default"
            ));
        }
        None if !ctx.registry_set.is_empty() && ctx.registry_set.default_name().is_none() => {
            return Err(format!(
                "no default registry (the configured one is no longer in the dispatcher \
                 topology); pass `registry`, one of {known:?}"
            ));
        }
        _ => {}
    }

    if ctx
        .journal
        .closure_by_name(&name)
        .map_err(|e| format!("{e}"))?
        .is_some()
    {
        return Err(format!(
            "closure {name:?} already exists; abandon it first to recreate"
        ));
    }

    let state = if paused {
        ClosureState::Paused
    } else {
        ClosureState::Active
    };
    ctx.journal
        .insert_closure_with_state(
            &crate::rows::NewClosure { name: name.clone(), spec_path: String::new() },
            state,
            note.as_deref(),
            registry.as_deref(),
        )
        .map_err(|e| format!("{e}"))?;

    let after = ctx
        .journal
        .closure_by_name(&name)
        .map_err(|e| format!("{e}"))?
        .ok_or_else(|| format!("closure {name:?} vanished after insert"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

pub(super) fn tool_closure_pause(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let note = opt_arg_string(args, "note");
    let after = ctx
        .journal
        .set_closure_state(
            &name,
            ClosureState::Paused,
            &[ClosureState::Active],
            note.as_deref(),
        )
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

pub(super) fn tool_closure_resume(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let after = ctx
        .journal
        .set_closure_state(
            &name,
            ClosureState::Active,
            &[ClosureState::Paused],
            None,
        )
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

pub(super) fn tool_closure_abandon(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let reason = arg_string(args, "reason")?;
    let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let after = ctx
        .journal
        .abandon_closure(&name, &reason, force)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

pub(super) fn tool_closure_reap(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let dirs = ctx
        .data_dirs
        .as_ref()
        .ok_or_else(|| "closure_reap requires a data dir; none configured".to_string())?;
    let out =
        crate::reap::reap_closure(dirs, ctx.journal, &name).map_err(|e| format!("{e}"))?;
    let after = ctx
        .journal
        .closure_by_name(&name)
        .map_err(|e| format!("{e}"))?;
    Ok(json!({
        "closure": after.as_ref().map(closure_json),
        "bytes_freed": out.bytes_freed,
        "candidate_dirs_removed": out.candidate_dirs_removed,
        "logs_removed": out.logs_removed,
        "already_reaped": out.already_reaped,
    }))
}

pub(crate) fn tool_target_abandon(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let resolved_by = arg_string(args, "resolved_by")?;
    super::for_each_item(args, "id", "ids", |a| target_abandon_as(ctx, a, &resolved_by))
}

/// `resolved_by` is an argument over MCP and the token sub over designer-api; one cascade for both.
pub(crate) fn target_abandon_as(
    ctx: &Context<'_>,
    args: &Value,
    resolved_by: &str,
) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let reason = arg_string(args, "reason")?;
    let id = TargetId::from(id_str.as_str());
    let after = ctx
        .journal
        .abandon_target(&id, resolved_by, &reason)
        .map_err(|e| format!("{e}"))?;

    // Evict first, so a reopened dependent rebuilds without re-linking the withdrawn build.
    if let Some(dirs) = ctx.data_dirs.as_ref() {
        if let Ok(Some(closure)) = ctx.journal.get_closure(&after.closure_id) {
            let roots = crate::decision::closure_stage_roots(
                &ctx.registry_set,
                closure.registry.as_deref(),
                ctx.topology().as_ref(),
            );
            let _ = crate::reap::reconcile_store(dirs, ctx.journal, &closure.name, &roots);
        }
    }
    let cascade =
        crate::closure::cascade_abandoned_dependents(ctx.journal, &after.closure_id, &after.name)
            .map_err(|e| format!("{e}"))?;

    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target": target_json(&after),
        "reopened_dependents": cascade.reopened,
        "reverted_dependents": cascade.reverted,
        "stale_promoted_dependents": cascade.stale_promoted,
        "designer_woken": woken,
    }))
}

pub(super) fn tool_target_retry(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    super::for_each_item(args, "id", "ids", |a| target_retry_one(ctx, a))
}

fn target_retry_one(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let resolved_by = arg_string(args, "resolved_by")?;
    let id = TargetId::from(id_str.as_str());
    let after = ctx
        .journal
        .retry_target(&id, &resolved_by)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target": target_json(&after),
        "designer_woken": woken,
    }))
}

pub(super) fn tool_target_revert_accept(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let reverted_by = arg_string(args, "reverted_by")?;
    let note = args.get("note").and_then(Value::as_str);
    let id = TargetId::from(id_str.as_str());
    // No store eviction: the attempt still stands and keeps its N-V-R in the pin map.
    let (after, proposal) = ctx
        .journal
        .revert_acceptance(&id, &reverted_by, note)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target": target_json(&after),
        "proposal_id": proposal.as_str(),
        "designer_woken": woken,
    }))
}

pub(super) fn tool_attempt_replay(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let id = crate::id::AttemptId::from(id_str.as_str());
    let original = ctx
        .journal
        .get_attempt(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let Some(dispatcher) = ctx.dispatcher.as_ref() else {
        return Err(
            "designer-mcp was started without a dispatcher; attempt_replay disabled"
                .to_string(),
        );
    };

    // Journal the intent before dispatching, so a rejected submit is recorded too.
    let replay_id = ctx
        .journal
        .insert_attempt(&crate::rows::NewAttempt {
            target_id: original.target_id.clone(),
            parent_id: Some(id.clone()),
            recipe_path: original.recipe_path.clone(),
            mutation: json!({
                "source": "attempt_replay",
                "of": id.as_str(),
            })
            .to_string(),
            budget_class: original.budget_class.clone(),
        })
        .map_err(|e| format!("insert child attempt: {e}"))?;

    let recipe_path = std::path::Path::new(&original.recipe_path);
    let run = match dispatcher.client.submit_scratch(
        recipe_path,
        &dispatcher.stage_repo,
        None,
        autobuilder_api::BuildMode::Release,
        // Attestations ride only the runner path (docs/design/upstream-signature-attestation.md).
        Vec::new(),
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = ctx.journal.attempt_finish(
                &replay_id,
                crate::model::AttemptVerdict::Error,
                Some(&format!("{e}")),
                None,
            );
            return Err(format!("dispatcher submit: {e}"));
        }
    };
    // Best-effort: the replay races the dispatcher's job materialisation.
    let job_id_opt = dispatcher
        .client
        .list_jobs_for_run(&run.id)
        .ok()
        .and_then(|jobs| jobs.into_iter().next().map(|j| j.id));
    ctx.journal
        .attempt_set_dispatch(
            &replay_id,
            run.id.as_str(),
            job_id_opt.as_ref().map(|j| j.as_str()),
        )
        .map_err(|e| format!("attempt_set_dispatch: {e}"))?;
    // Fire-and-forget, so replays can be chained without blocking.
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "original_attempt_id": id,
        "replay_attempt_id": replay_id,
        "run_id": run.id.as_str(),
        "designer_woken": woken,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    use crate::id::{ClosureId, TargetId};
    use crate::journal::Journal;
    use crate::mcp::test_support::*;
    use crate::mcp::{Context, DispatcherCtx};
    use crate::model::{BlockKind, BlockState, ProposalState, TargetState};
    use crate::rows::{NewAttempt, NewBlock, NewTarget};
    use crate::wake;

    /// Set up a journal + filesystem suitable for the approve
    /// path: a candidate recipe dir with the minimum file set
    /// `promote_proposal` requires (a single `recipe.toml`), a
    /// canonical root with `registry.toml`, and a proposal pointing
    /// at the candidate. Returns the tempdir (keepalive), the
    /// canonical root, the proposal id, and the target id.
    fn seed_approve_setup(
        j: &Journal,
        name: &str,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        crate::id::ProposalId,
        TargetId,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        // Candidate recipe dir.
        let cand = tmp.path().join("candidate").join(name);
        std::fs::create_dir_all(&cand).unwrap();
        std::fs::write(
            cand.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n"
            ),
        )
        .unwrap();
        std::fs::create_dir_all(cand.join("patches")).unwrap();
        // Canonical root.
        let canon = tmp.path().join("canonical");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            "[registry]\nname = \"test\"\n",
        )
        .unwrap();
        // Journal rows.
        let c = seed_closure(j, "stage1");
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: name.into(),
                upstream: format!("https://example.com/{name}.tar.gz"),
                topo_rank: 0,
                recipe_path: Some(cand.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: cand.to_str().unwrap().into(),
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
                rationale: "1 attempt".into(),
            })
            .unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (tmp, canon, p, t)
    }

    /// Reject/withdraw tests don't need a canonical tree; the
    /// pre-fix seed_proposal sufficed for those. Kept as the
    /// lightweight setup for the non-approve paths.
    fn seed_proposal(j: &Journal) -> (crate::id::ProposalId, TargetId) {
        let c = seed_closure(j, "stage1");
        let t = seed_target(j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p = j.propose_promotion(&crate::rows::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "1 attempt".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (p, t)
    }

    #[test]
    fn proposal_decide_approve_refused_over_mcp_even_when_promotable() {
        // Promotion is a human-only privilege (dispatch-web ->
        // designer-api, RBAC Curator). Even with the canonical root
        // fully wired so the promote ceremony *could* run, the MCP
        // surface must refuse approve and leave the journal and the
        // canonical tree untouched -- no agent may land a recipe.
        let j = fresh();
        let (_keepalive, canon, p, t) = seed_approve_setup(&j, "m4");
        let ctx = Context::read_only(&j).with_canonical_root(&canon);
        let v = call_with_ctx(
            &ctx,
            "proposal_decide",
            json!({
                "id": p.as_str(),
                "decision": "approve",
                "decided_by": "auke",
                "note": "LGTM",
            }),
        );
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("human-only"), "{}", tool_text(&v));
        // Nothing promoted: proposal stays Pending, target stays Proposed.
        let prop = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Pending);
        assert!(prop.decided_at.is_none());
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Proposed);
        // No canonical-tree side effects.
        assert!(!canon.join("recipes/m4/recipe.toml").exists());
    }

    #[test]
    fn proposal_decide_approve_refused_without_canonical_root() {
        // Refusal is unconditional on server config: with no canonical
        // root configured the approve still fails with the human-only
        // message (not a canonical-root-missing message) and touches
        // nothing.
        let j = fresh();
        let (p, t) = seed_proposal(&j);
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "approve",
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("human-only"), "{}", tool_text(&v));
        // Nothing touched: proposal stays Pending, target stays Proposed.
        let prop = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Pending);
        assert!(prop.decided_at.is_none());
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Proposed);
    }

    #[test]
    fn proposal_decide_reject_returns_target_to_pending() {
        let j = fresh();
        let (p, t) = seed_proposal(&j);
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "reject",
            "decided_by": "auke",
            "note": "needs cleanup",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "rejected");
        // Target returns to Pending after the reject; the
        // runner's pickup query expects Pending.
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);
    }

    #[test]
    fn proposal_decide_invalid_decision_is_tool_error() {
        let j = fresh();
        let (p, _) = seed_proposal(&j);
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "merge",
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("approve"));
    }

    #[test]
    fn proposal_decide_already_decided_is_tool_error() {
        let j = fresh();
        let (p, _) = seed_proposal(&j);
        let _ = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "reject",
            "decided_by": "auke",
        }));
        // Second decision on the already-decided proposal must fail.
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "withdraw",
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn proposal_decide_with_pidfile_attempts_to_wake() {
        // End-to-end: write a pidfile for ourselves, install SIG_IGN
        // so the signal doesn't kill the test, decide a proposal,
        // and assert designer_woken=true. Reject wakes designer the
        // same way approve would; approve is not callable over MCP.
        let _lock = wake::test_flag_lock();
        wake::install_sigusr1_handler().unwrap();
        let j = fresh();
        let (p, _) = seed_proposal(&j);
        let pid_tmp = tempfile::tempdir().unwrap();
        let pid_path = pid_tmp.path().join("designer.pid");
        wake::write_pidfile(&pid_path).unwrap();

        let ctx = Context::with_pidfile(&j, &pid_path);
        let v = call_with_ctx(&ctx, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "reject",
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "rejected");
        assert_eq!(body["designer_woken"], true);
    }

    fn seed_open_block(j: &Journal) -> (BlockId, TargetId) {
        let c = seed_closure(j, "stage1");
        let t = seed_target(j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "configure fails".into(),
            detail: "...".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        (b, t)
    }

    #[test]
    fn block_resolve_retry_returns_target_to_pending() {
        let j = fresh();
        let (b, t) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["resolution"], "retry");
        assert_eq!(body["target_snapshot"]["state"], "pending");
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);
    }

    #[test]
    fn block_resolve_try_mutation_records_mutation_in_resolution() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "try_mutation",
            "resolved_by": "auke",
            "mutation": r#"{"set":{"build_deps":["readline"]}}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert!(body["resolution"].as_str().unwrap().starts_with("try_mutation: "));
        assert!(body["resolution"].as_str().unwrap().contains("readline"));
        assert_eq!(body["target_snapshot"]["state"], "pending");
    }

    #[test]
    fn block_resolve_try_mutation_without_mutation_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "try_mutation",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("mutation"));
    }

    #[test]
    fn block_resolve_abandon_marks_target_abandoned() {
        let j = fresh();
        let (b, t) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "abandon",
            "resolved_by": "auke",
            "reason": "deprecated upstream",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["resolution"], "deprecated upstream");
        assert_eq!(body["target_snapshot"]["state"], "abandoned");
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Abandoned);
    }

    #[test]
    fn block_resolve_abandon_without_reason_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "abandon",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("reason"));
    }

    #[test]
    fn block_resolve_invalid_instruction_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "punt",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn block_resolve_already_resolved_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let _ = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn block_resolve_with_pidfile_attempts_to_wake() {
        let _lock = wake::test_flag_lock();
        wake::install_sigusr1_handler().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("designer.pid");
        wake::write_pidfile(&pid_path).unwrap();

        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let ctx = Context::with_pidfile(&j, &pid_path);
        let v = call_with_ctx(&ctx, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["designer_woken"], true);
    }

    #[test]
    fn closure_create_defaults_to_paused() {
        let j = fresh();
        let v = call(&j, "closure_create", json!({ "name": "import-batch" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "paused");
        assert_eq!(body["closure"]["name"], "import-batch");
        assert_eq!(j.closure_by_name("import-batch").unwrap().unwrap().state.as_str(), "paused");
    }

    #[test]
    fn closure_create_active_when_paused_false() {
        let j = fresh();
        let v = call(&j, "closure_create", json!({ "name": "live", "paused": false }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "active");
    }

    #[test]
    fn closure_create_records_note() {
        let j = fresh();
        let v = call(&j, "closure_create", json!({ "name": "n", "note": "mass import 2026-06-10" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["note"], "mass import 2026-06-10");
    }

    #[test]
    fn closure_create_records_known_registry() {
        let j = fresh();
        let ctx = Context::read_only(&j)
            .with_registry_set(crate::config::RegistrySet::single("staging", "/r/staging"));
        let v = call_with_ctx(&ctx, "closure_create", json!({ "name": "edge", "registry": "staging" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["registry"], "staging");
        assert_eq!(
            j.closure_by_name("edge").unwrap().unwrap().registry.as_deref(),
            Some("staging")
        );
    }

    #[test]
    fn closure_create_rejects_unknown_registry() {
        let j = fresh();
        let ctx = Context::read_only(&j)
            .with_registry_set(crate::config::RegistrySet::single("dev", "/r/dev"));
        let v = call_with_ctx(&ctx, "closure_create", json!({ "name": "x", "registry": "ghost" }));
        assert!(tool_text(&v).contains("not configured"), "{}", tool_text(&v));
        // Nothing was created.
        assert!(j.closure_by_name("x").unwrap().is_none());
    }

    #[test]
    fn closure_create_rejects_existing_name() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_create", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_pause_active_to_paused() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_pause", json!({ "name": "stage1", "note": "lunch" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "paused");
        assert_eq!(body["closure"]["note"], "lunch");
    }

    #[test]
    fn closure_pause_when_already_paused_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_pause", json!({ "name": "stage1" }));
        let v = call(&j, "closure_pause", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_resume_paused_to_active() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_pause", json!({ "name": "stage1" }));
        let v = call(&j, "closure_resume", json!({ "name": "stage1" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "active");
    }

    #[test]
    fn closure_resume_active_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_resume", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_abandon_records_reason_in_note() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "deprecated by stage1.5",
        }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "abandoned");
        assert_eq!(body["closure"]["note"], "deprecated by stage1.5");
    }

    #[test]
    fn closure_abandon_works_on_paused() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_pause", json!({ "name": "stage1" }));
        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "no longer needed",
        }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "abandoned");
    }

    #[test]
    fn closure_abandon_refuses_a_staged_member_and_says_how_to_proceed() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "flagger");
        j.advance_target_state(&t, TargetState::Accepted).unwrap();

        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "completed work",
        }));
        assert_eq!(v["result"]["isError"], true);
        let text = tool_text(&v);
        assert!(text.contains("flagger"), "got {text}");
        assert!(text.contains("staged"), "got {text}");
        assert!(text.contains("force"), "got {text}");
        // Refused, so the closure is still workable.
        assert_eq!(
            j.closure_by_name("stage1").unwrap().unwrap().state,
            ClosureState::Active
        );
    }

    #[test]
    fn closure_abandon_force_discards_a_staged_member() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "flagger");
        j.advance_target_state(&t, TargetState::Accepted).unwrap();

        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "discarding",
            "force": true,
        }));
        assert_eq!(payload(&v)["closure"]["state"], "abandoned");
    }

    #[test]
    fn closure_abandon_already_abandoned_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_abandon", json!({ "name": "stage1", "reason": "x" }));
        let v = call(&j, "closure_abandon", json!({ "name": "stage1", "reason": "again" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_reap_refuses_non_terminal() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let ctx = Context::read_only(&j).with_data_dirs_inline(dirs);
        let v = call_with_ctx(&ctx, "closure_reap", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_reap_terminal_stamps_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_abandon", json!({ "name": "stage1", "reason": "done" }));
        let ctx = Context::read_only(&j).with_data_dirs_inline(dirs);

        let first = payload(&call_with_ctx(&ctx, "closure_reap", json!({ "name": "stage1" })));
        assert_eq!(first["already_reaped"], false);
        assert!(first["closure"]["reaped_at"].is_string());

        let again = payload(&call_with_ctx(&ctx, "closure_reap", json!({ "name": "stage1" })));
        assert_eq!(again["already_reaped"], true);
    }

    #[test]
    fn closure_reap_without_data_dirs_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_reap", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn target_abandon_without_open_block_just_transitions() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Building).unwrap();
        let v = call(&j, "target_abandon", json!({
            "id": t.as_str(),
            "reason": "upstream dead",
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["target"]["state"], "abandoned");
    }

    #[test]
    fn target_abandon_with_open_block_resolves_block_too() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let _ = call(&j, "target_abandon", json!({
            "id": t.as_str(),
            "reason": "upstream dead",
            "resolved_by": "auke",
        }));
        let block = j.get_block(&b).unwrap().unwrap();
        assert_eq!(block.state, BlockState::Resolved);
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Abandoned);
    }

    #[test]
    fn target_abandon_already_terminal_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Promoted).unwrap();
        let v = call(&j, "target_abandon", json!({
            "id": t.as_str(),
            "reason": "x",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn target_retry_from_blocked_returns_to_pending() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let _b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let v = call(&j, "target_retry", json!({
            "id": t.as_str(),
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["target"]["state"], "pending");
        assert!(body["target"]["blocked_on"].is_null());
    }

    #[test]
    fn target_retry_terminal_state_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Abandoned).unwrap();
        let v = call(&j, "target_retry", json!({
            "id": t.as_str(),
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    fn seed_staged_accept(j: &Journal, c: &ClosureId, name: &str) -> TargetId {
        let t = seed_target(j, c, name);
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&crate::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        j.accept_proposal_advancing_target(&p, "auke", None).unwrap();
        t
    }

    #[test]
    fn target_revert_accept_returns_target_to_proposed_with_a_live_proposal() {
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_staged_accept(&j, &c, "gnome-shell");

        let v = call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
            "note": "built against a withdrawn gcr",
        }));
        let body = payload(&v);
        assert_eq!(body["target"]["state"], "proposed");
        let fresh_id = body["proposal_id"].as_str().unwrap();
        let prop = j.get_proposal(&ProposalId::from(fresh_id)).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Pending);
        assert_eq!(prop.target_id, t);
    }

    #[test]
    fn target_revert_accept_note_is_optional() {
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_staged_accept(&j, &c, "m4");
        let v = call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
        }));
        assert_eq!(payload(&v)["target"]["state"], "proposed");
    }

    #[test]
    fn target_revert_accept_on_unaccepted_target_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        let v = call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn target_revert_accept_then_retry_rebuilds() {
        // The pairing that target_abandon cannot offer: un-accept, then
        // rebuild. See docs/design/staged-promotion.md.
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_staged_accept(&j, &c, "gnome-shell");
        call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
        }));
        let v = call(&j, "target_retry", json!({
            "id": t.as_str(),
            "resolved_by": "sofar",
        }));
        assert_eq!(payload(&v)["target"]["state"], "pending");
    }

    #[test]
    fn attempt_replay_without_dispatcher_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        let v = call(&j, "attempt_replay", json!({ "id": a.as_str() }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("dispatcher"));
    }

    #[test]
    fn attempt_replay_unknown_id_is_tool_error() {
        let j = fresh();
        let v = call(&j, "attempt_replay", json!({ "id": "01ZZ000000000000000000000Z" }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    /// Spawn a one-shot UDS stub that returns a single 202 with a
    /// run JSON body. Returns once the listener has bound.
    fn spawn_dispatcher_stub(socket: std::path::PathBuf, run_id: &str) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc::sync_channel;
        let body = format!(
            r#"{{
                "id": "{run_id}",
                "trigger": {{ "kind": "manual", "operator": "designer" }},
                "mode": "release",
                "registry": "_scratch",
                "registry_sha": "",
                "stage_repo": "stage-dev",
                "started_at": "2026-05-17T00:00:00Z",
                "summary": {{"recipes_total":1,"recipes_ok":0,"recipes_fail":0,"recipes_skip":0}},
                "recipe_path": "/abs"
            }}"#
        );
        let resp = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp_bytes: Vec<u8> = resp.into_bytes();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        std::thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = vec![0u8; 65536];
                // Drain request through end of headers; the body
                // length doesn't matter for the stub.
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(&resp_bytes);
                let _ = conn.flush();
            }
        });
        ready_rx.recv().unwrap();
    }

    #[test]
    fn attempt_replay_happy_path_inserts_child_attempt_and_returns_run_id() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        spawn_dispatcher_stub(socket.clone(), "01KAB000000000000000000000");

        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let original = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: r#"{"k":"v"}"#.into(),
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_finish(&original, crate::model::AttemptVerdict::FailCompile, None, None)
            .unwrap();

        let client = crate::dispatcher::DispatcherClient::new(&socket, "tok");
        let dctx = DispatcherCtx {
            client,
            stage_repo: "stage-dev".into(),
        };
        let ctx = Context::read_only(&j).with_dispatcher_inline(dctx);
        let v = call_with_ctx(&ctx, "attempt_replay", json!({ "id": original.as_str() }));
        let body = payload(&v);
        assert_eq!(body["original_attempt_id"], serde_json::to_value(&original).unwrap());
        let replay_id_str = body["replay_attempt_id"].as_str().expect("replay id");
        assert_eq!(body["run_id"], "01KAB000000000000000000000");
        let replay_id = crate::id::AttemptId::from(replay_id_str);
        let child = j.get_attempt(&replay_id).unwrap().unwrap();
        assert_eq!(child.parent_id.as_ref(), Some(&original));
        assert_eq!(child.recipe_path, "/abs/m4");
        assert_eq!(child.run_id.as_deref(), Some("01KAB000000000000000000000"));
    }

}
