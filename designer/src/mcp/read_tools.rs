//! Read-only tools over the journal: closures, targets, blocks, attempts, proposals and the build floor.

use serde_json::{Value, json};

use crate::error::Error;
use crate::id::{AttemptId, BlockId, ClosureId, ProposalId, TargetId};
use crate::journal::Journal;
use crate::model::{BlockState, ProposalState, TargetState};

use super::{Context, arg_string, closure_json, resolve_state_filter};


type ReapPlanFn<'a> = dyn Fn(&crate::layout::DataDirs, &Journal, &str) -> Result<crate::reap::ReclaimPlan, Error> + 'a;

pub(crate) fn tool_closure_list_filtered(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    closure_list_filtered(ctx, args, &crate::reap::plan)
}

fn closure_list_filtered(ctx: &Context<'_>, args: &Value, plan: &ReapPlanFn<'_>) -> Result<Value, String> {
    let journal = ctx.journal;
    let states = list_arg(args, "state");
    let name = super::opt_arg_string(args, "name");
    let created_by = super::opt_arg_string(args, "created_by");
    let mut closures: Vec<_> = journal
        .list_closures()
        .map_err(|e| format!("sqlite: {e}"))?
        .into_iter()
        .filter(|c| states.is_empty() || states.iter().any(|s| s == c.state.as_str()))
        .filter(|c| name.as_deref().is_none_or(|n| c.name.contains(n)))
        .filter(|c| created_by.as_deref().is_none_or(|u| c.created_by.as_deref() == Some(u)))
        .collect();
    // Page before the loop so only the rows returned pay for a reap plan.
    let total = closures.len();
    let limit = limit_arg(args);
    if let Some(limit) = limit {
        closures.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        closures.truncate(limit);
    }
    let mut counts = target_counts_by_closure(journal, None).map_err(|e| e.to_string())?;
    let mut out: Vec<Value> = Vec::with_capacity(closures.len());
    for c in &closures {
        // Reclaimable disk is only walked when a reap could run.
        let reclaimable = match ctx.data_dirs.as_ref() {
            None => Value::Null,
            Some(_) if !crate::reap::is_terminal(c.state) || c.reaped_at.is_some() => json!(0),
            Some(dirs) => plan(dirs, journal, &c.name)
                .map(|p| json!(p.bytes))
                .unwrap_or(Value::Null),
        };
        let mut row = closure_json(c);
        row["target_counts"] = Value::Object(counts.remove(&c.id).unwrap_or_else(zero_target_counts));
        row["reclaimable_bytes"] = reclaimable;
        out.push(row);
    }
    Ok(match limit {
        None => json!({ "closures": out }),
        Some(limit) => json!({ "closures": out, "total": total, "truncated": total > limit }),
    })
}

/// A comma-separated list argument, empty when absent.
fn list_arg(args: &Value, key: &str) -> Vec<String> {
    super::opt_arg_string(args, key)
        .map(|s| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default()
}

/// `limit`, as a number or (from a query string) as text.
fn limit_arg(args: &Value) -> Option<usize> {
    match args.get("limit")? {
        Value::Number(n) => n.as_u64().map(|n| n as usize),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// With `limit`, the newest `limit` rows by `created_at` and how many
/// matched in all; without it, every row in the order given, as before.
fn page(key: &str, mut rows: Vec<Value>, args: &Value) -> Value {
    let Some(limit) = limit_arg(args) else {
        return json!({ key: rows });
    };
    let total = rows.len();
    rows.sort_by(|a, b| b["created_at"].as_str().cmp(&a["created_at"].as_str()));
    rows.truncate(limit);
    json!({ key: rows, "total": total, "truncated": total > limit })
}

/// The closure id a `closure` (name) argument names, if given.
fn closure_arg(journal: &Journal, args: &Value) -> Result<Option<ClosureId>, String> {
    match super::opt_arg_string(args, "closure") {
        None => Ok(None),
        Some(n) => journal
            .closure_by_name(&n)
            .map_err(|e| format!("sqlite: {e}"))?
            .map(|c| Some(c.id))
            .ok_or_else(|| format!("closure {n:?} not found")),
    }
}

fn zero_target_counts() -> serde_json::Map<String, Value> {
    TargetState::ALL.iter().map(|s| (s.as_str().to_string(), json!(0))).collect()
}

fn target_counts_by_closure(
    journal: &Journal,
    closure_id: Option<&ClosureId>,
) -> Result<std::collections::HashMap<ClosureId, serde_json::Map<String, Value>>, Error> {
    let mut by: std::collections::HashMap<ClosureId, serde_json::Map<String, Value>> =
        std::collections::HashMap::new();
    for (c, state, n) in journal.target_state_counts(closure_id)? {
        by.entry(c)
            .or_insert_with(zero_target_counts)
            .insert(state.as_str().to_string(), json!(n));
    }
    Ok(by)
}

pub(crate) fn tool_target_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'id' argument".to_string())?;
    let id = TargetId::from(id_str);
    let target = journal
        .get_target(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("target {id_str:?} not found"))?;
    let attempts = journal
        .list_attempts_for_target(&id)
        .map_err(|e| format!("sqlite: {e}"))?;
    // An external contribution: who authored it and the pull request it
    // came from; null for our own work.
    let credit = journal.target_credit(&id).map_err(|e| format!("sqlite: {e}"))?;
    let credit = if credit.is_empty() {
        Value::Null
    } else {
        json!({
            "contributor": credit.contributor.map(|c| json!({ "name": c.name, "email": c.email })),
            "pull_request": credit.pull_request,
        })
    };

    let attempt_ladder: Vec<Value> = attempts
        .into_iter()
        .map(|a| {
            json!({
                "id": a.id,
                "parent_id": a.parent_id,
                "recipe_path": a.recipe_path,
                "mutation": a.mutation,
                "run_id": a.run_id,
                "started_at": a.started_at,
                "finished_at": a.finished_at,
                "verdict": a.verdict.map(|v| v.as_str()),
                "error_excerpt": a.error_excerpt,
                "log_path": a.log_path,
                "budget_class": a.budget_class,
                "created_at": a.created_at,
            })
        })
        .collect();

    Ok(json!({
        "id": target.id,
        "closure_id": target.closure_id,
        "name": target.name,
        "upstream": target.upstream,
        "topo_rank": target.topo_rank,
        "state": target.state.as_str(),
        "attempts_used": target.attempts_used,
        "blocked_on": target.blocked_on,
        "recipe_path": target.recipe_path,
        "created_at": target.created_at,
        "updated_at": target.updated_at,
        "origin": target.origin.as_str(),
        "cause": target.cause,
        // Members of one plan promote all-or-none.
        "plan_id": target.plan_id,
        "credit": credit,
        "attempts": attempt_ladder,
    }))
}

pub(crate) fn tool_block_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'id' argument".to_string())?;
    let id = BlockId::from(id_str);
    let block = journal
        .get_block(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("block {id_str:?} not found"))?;

    let target_snapshot = match &block.target_id {
        Some(tid) => journal
            .get_target(tid)
            .map_err(|e| format!("sqlite: {e}"))?
            .map(|t| {
                json!({
                    "id": t.id,
                    "name": t.name,
                    "state": t.state.as_str(),
                    "closure_id": t.closure_id,
                })
            }),
        None => None,
    };

    Ok(json!({
        "id": block.id,
        "target_id": block.target_id,
        "closure_id": block.closure_id,
        "kind": block.kind.as_str(),
        "summary": block.summary,
        "detail": block.detail,
        "attempts_ladder": block.attempts_ladder,
        "state": block.state.as_str(),
        "created_at": block.created_at,
        "resolved_at": block.resolved_at,
        "resolved_by": block.resolved_by,
        "resolution": block.resolution,
        "waiting_for_target_id": block.waiting_for_target_id,
        "target_snapshot": target_snapshot,
    }))
}

pub(crate) fn tool_closure_status(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let name = arg_string(args, "name")?;
    let closure = journal
        .closure_by_name(&name)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("closure {name:?} not found"))?;
    let counts = Value::Object(
        target_counts_by_closure(journal, Some(&closure.id))
            .map_err(|e| e.to_string())?
            .remove(&closure.id)
            .unwrap_or_else(zero_target_counts),
    );
    // Open blocks attached to this closure or any of its targets.
    let conn = journal.conn();
    let mut stmt = conn
        .prepare(
            "SELECT b.id, b.target_id, b.kind, b.summary, b.created_at, t.name \
             FROM blocks b \
             LEFT JOIN targets t ON t.id = b.target_id \
             WHERE b.state = 'open' \
               AND (b.closure_id = ?1 OR t.closure_id = ?1) \
             ORDER BY b.created_at ASC",
        )
        .map_err(|e| format!("sqlite: {e}"))?;
    let open_blocks: Vec<Value> = stmt
        .query_map(rusqlite::params![&closure.id], |row| {
            Ok(json!({
                "id": row.get::<_, BlockId>(0)?,
                "target_id": row.get::<_, Option<TargetId>>(1)?,
                "kind": row.get::<_, String>(2)?,
                "summary": row.get::<_, String>(3)?,
                "created_at": row.get::<_, String>(4)?,
                "target_name": row.get::<_, Option<String>>(5)?,
            }))
        })
        .map_err(|e| format!("sqlite: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite: {e}"))?;
    let in_flight = in_flight_attempts(ctx, &closure.id)?;
    let targets = journal
        .all_targets_in_closure(&closure.id)
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "id": closure.id,
        "name": closure.name,
        "spec_path": closure.spec_path,
        "state": closure.state.as_str(),
        "stage_mode": closure.stage_mode,
        "created_at": closure.created_at,
        "updated_at": closure.updated_at,
        "target_counts": counts,
        "plans": plan_progress(&targets),
        "open_blocks": open_blocks,
        "in_flight": in_flight,
    }))
}

/// Past this many in-flight attempts, the rest are listed without asking
/// the dispatcher about each one.
const IN_FLIGHT_JOB_LOOKUPS: usize = 32;
const JOB_LOG_TAIL_BYTES: u64 = 16 * 1024;

/// Every dispatched, unfinished attempt in the closure with its job's state
/// and what the job is doing when that is not the build itself: a fresh
/// install's first build sits for many minutes waiting on a repo sync or
/// downloading the repo cache, and a bare `building` reads as a hang.
fn in_flight_attempts(ctx: &Context<'_>, closure: &ClosureId) -> Result<Vec<Value>, String> {
    let conn = ctx.journal.conn();
    let mut stmt = conn
        .prepare(
            "SELECT a.id, a.target_id, t.name, a.job_id, a.started_at \
             FROM attempts a JOIN targets t ON t.id = a.target_id \
             WHERE t.closure_id = ?1 AND a.started_at IS NOT NULL AND a.finished_at IS NULL \
             ORDER BY a.started_at ASC",
        )
        .map_err(|e| format!("sqlite: {e}"))?;
    let rows = stmt
        .query_map(rusqlite::params![closure], |row| {
            Ok((
                row.get::<_, AttemptId>(0)?,
                row.get::<_, TargetId>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|e| format!("sqlite: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite: {e}"))?;
    Ok(rows
        .into_iter()
        .enumerate()
        .map(|(i, (attempt_id, target_id, target_name, job_id, started_at))| {
            let job = match (&ctx.dispatcher, &job_id) {
                (Some(d), Some(id)) if i < IN_FLIGHT_JOB_LOOKUPS => {
                    d.client.get_job(&autobuilder_api::JobId::from(id.as_str())).ok()
                }
                _ => None,
            };
            let activity = job
                .as_ref()
                .and_then(|j| j.log_path.as_deref())
                .and_then(|p| read_tail(std::path::Path::new(p), JOB_LOG_TAIL_BYTES))
                .and_then(|tail| job_activity(&tail));
            json!({
                "attempt_id": attempt_id,
                "target_id": target_id,
                "target_name": target_name,
                "job_id": job_id,
                "started_at": started_at,
                "job_state": job.as_ref().map(|j| j.state),
                "activity": activity,
            })
        })
        .collect())
}

fn read_tail(path: &std::path::Path, bytes: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(size.saturating_sub(bytes))).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// The worker's latest line about waiting on or fetching federated repo
/// content, while that is still the last thing it has done: any later
/// `worker:` line means the build moved on past the sysroot.
fn job_activity(log_tail: &str) -> Option<String> {
    let last = log_tail.lines().rev().find(|l| l.starts_with("worker: "))?;
    let msg = last.strip_prefix("worker: ")?;
    let waiting = msg.starts_with("repo sync: ")
        || msg.starts_with("repo cache: ")
        || msg.starts_with("waiting for another job to assemble this floor");
    waiting.then(|| msg.to_string())
}

/// Per-plan progress: a plan lands all-or-none, which a closure-wide state count cannot show.
fn plan_progress(targets: &[crate::rows::Target]) -> Vec<Value> {
    use std::collections::BTreeMap;
    let mut by_plan: BTreeMap<&str, (usize, usize, usize, Vec<&str>)> = BTreeMap::new();
    for t in targets {
        let Some(plan) = t.plan_id.as_deref() else {
            continue;
        };
        let e = by_plan.entry(plan).or_default();
        if matches!(t.state, crate::model::TargetState::Abandoned) {
            e.2 += 1;
            continue;
        }
        e.0 += 1;
        if matches!(
            t.state,
            crate::model::TargetState::Accepted | crate::model::TargetState::Promoted
        ) {
            e.1 += 1;
        } else {
            e.3.push(t.name.as_str());
        }
    }
    by_plan
        .into_iter()
        .map(|(plan, (members, decided, abandoned, waiting))| {
            json!({
                "plan_id": plan,
                "members": members,
                "decided": decided,
                "abandoned": abandoned,
                "complete": waiting.is_empty(),
                "waiting_on": waiting,
            })
        })
        .collect()
}

pub(crate) fn tool_closure_test_diff(journal: &Journal, args: &Value) -> Result<Value, String> {
    use std::collections::BTreeMap;
    let baseline_name = arg_string(args, "baseline")?;
    let current_name = arg_string(args, "current")?;
    let resolve = |name: &str| -> Result<_, String> {
        journal
            .closure_by_name(name)
            .map_err(|e| format!("sqlite: {e}"))?
            .ok_or_else(|| format!("closure {name:?} not found"))
    };
    let baseline = resolve(&baseline_name)?;
    let current = resolve(&current_name)?;

    // Each arch's suite is its own result.
    let index = |c_id| -> Result<BTreeMap<(String, String), crate::rows::BuildMetric>, String> {
        let mut m = BTreeMap::new();
        for row in journal
            .build_metrics_for_closure(c_id)
            .map_err(|e| format!("sqlite: {e}"))?
        {
            m.insert((row.recipe_name.clone(), row.arch.clone()), row);
        }
        Ok(m)
    };
    let base = index(&baseline.id)?;
    let curr = index(&current.id)?;

    let counts_json = |m: &crate::rows::BuildMetric| {
        json!({
            "version": m.version,
            "release": m.release,
            "passed": m.passed,
            "failed": m.failed,
            "skipped": m.skipped,
            "errored": m.errored,
            "xfailed": m.xfailed,
            "status": m.status,
            "recorded_at": m.recorded_at,
        })
    };

    let mut keys: Vec<(String, String)> = base.keys().chain(curr.keys()).cloned().collect();
    keys.sort();
    keys.dedup();

    let (mut regressions, mut improvements, mut new_pkgs, mut removed) = (0, 0, 0, 0);
    let mut packages = Vec::new();
    for (name, arch) in keys {
        let b = base.get(&(name.clone(), arch.clone()));
        let c = curr.get(&(name.clone(), arch.clone()));
        let kind = match (b, c) {
            (None, Some(_)) => {
                new_pkgs += 1;
                "new"
            }
            (Some(_), None) => {
                removed += 1;
                "removed"
            }
            (Some(bm), Some(cm)) => {
                let broken = |m: &crate::rows::BuildMetric| {
                    matches!(m.status.as_str(), "parse_error" | "failed_to_run" | "timed_out")
                };
                if cm.failed > bm.failed
                    || cm.passed < bm.passed
                    || cm.errored > bm.errored
                    || (broken(cm) && !broken(bm))
                {
                    regressions += 1;
                    "regression"
                } else if cm.failed < bm.failed
                    || cm.passed > bm.passed
                    || cm.errored < bm.errored
                    || (broken(bm) && !broken(cm))
                {
                    improvements += 1;
                    "improvement"
                } else {
                    "unchanged"
                }
            }
            (None, None) => unreachable!("key came from one of the maps"),
        };
        // Skip the noise floor: only surface packages that moved.
        if kind == "unchanged" {
            continue;
        }
        packages.push(json!({
            "name": name,
            "arch": arch,
            "kind": kind,
            "baseline": b.map(counts_json),
            "current": c.map(counts_json),
        }));
    }

    Ok(json!({
        "baseline": baseline.name,
        "current": current.name,
        "summary": {
            "regressions": regressions,
            "improvements": improvements,
            "new": new_pkgs,
            "removed": removed,
            "changed_total": packages.len(),
        },
        "packages": packages,
    }))
}

/// Mirrors designer-api's `diff_roots_for`, so the diff baseline comes from the registry a promotion lands in.
fn diff_roots<'a>(
    ctx: &'a Context<'a>,
    closure_registry: Option<&str>,
) -> crate::proposal_diff::DiffRoots<'a> {
    let basename = |p: &'a std::path::Path| p.file_name().and_then(|s| s.to_str());
    let mut roots = crate::proposal_diff::DiffRoots {
        canonical_root: ctx.canonical_recipes_root.as_deref(),
        stage_root: ctx.scratch_stage_repo_root.as_deref(),
        scratch_root: ctx.scratch_root.as_deref(),
        closures_dir: ctx.data_dirs.as_ref().map(|d| d.closures.as_path()),
        registry_name: ctx.canonical_recipes_root.as_deref().and_then(basename),
        stage_repo_name: ctx.scratch_stage_repo_root.as_deref().and_then(basename),
    };
    if ctx.registry_set.is_empty() {
        return roots;
    }
    if let Some(name) = ctx.registry_set.name_for(closure_registry) {
        roots.registry_name = Some(name);
        if let Some(root) = ctx.registry_set.root_by_name(name) {
            roots.canonical_root = Some(root);
        }
        if let Some(root) = ctx
            .stage_repo_roots
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p.as_path())
        {
            roots.stage_root = Some(root);
        }
    }
    if let Some(stage_repo) = ctx.registry_set.stage_repo_for(closure_registry) {
        roots.stage_repo_name = Some(stage_repo);
    }
    roots
}

/// The `registry` column of the closure owning `target_id`, if any.
fn closure_registry_for_target(journal: &Journal, target_id: &TargetId) -> Option<String> {
    let target = journal.get_target(target_id).ok().flatten()?;
    let closure = journal.get_closure(&target.closure_id).ok().flatten()?;
    closure.registry
}

pub(crate) fn tool_attempt_inspect(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let id_str = arg_string(args, "id")?;
    let id = AttemptId::from(id_str.as_str());
    let a = journal
        .get_attempt(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let closure_registry = closure_registry_for_target(journal, &a.target_id);
    let roots = diff_roots(ctx, closure_registry.as_deref());
    let diff = match crate::proposal_diff::build_attempt_diff(journal, &roots, &id) {
        Ok(d) => serde_json::to_value(&d).unwrap_or(Value::Null),
        Err(e) => json!({ "error": e }),
    };
    Ok(json!({
        "id": a.id,
        "target_id": a.target_id,
        "parent_id": a.parent_id,
        "recipe_path": a.recipe_path,
        "mutation": a.mutation,
        "run_id": a.run_id,
        "started_at": a.started_at,
        "finished_at": a.finished_at,
        "verdict": a.verdict.map(|v| v.as_str()),
        "error_excerpt": a.error_excerpt,
        "log_path": a.log_path,
        "budget_class": a.budget_class,
        "created_at": a.created_at,
        "diff": diff,
    }))
}

pub(crate) fn tool_attempt_payload(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let id_str = arg_string(args, "id")?;
    let id = AttemptId::from(id_str.as_str());
    let a = journal
        .get_attempt(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let path = match super::opt_arg_string(args, "path") {
        Some(p) => Some(regex::Regex::new(&p).map_err(|e| format!("path is not a regex: {e}"))?),
        None => None,
    };
    let subpkg = super::opt_arg_string(args, "subpkg");
    let filter = crate::proposal_diff::PayloadFilter { subpkg: subpkg.as_deref(), path: path.as_ref() };
    let closure_registry = closure_registry_for_target(journal, &a.target_id);
    let roots = diff_roots(ctx, closure_registry.as_deref());
    crate::proposal_diff::build_attempt_payload(journal, &roots, &id, &filter).map_err(|e| e.to_string())
}

/// An attempt's build log. A running attempt has no log_path yet; its job
/// already has one.
pub(super) fn attempt_log_path(ctx: &Context<'_>, attempt: &crate::rows::Attempt) -> Option<String> {
    attempt.log_path.clone().or_else(|| {
        let job = attempt.job_id.as_deref()?;
        let d = ctx.dispatcher.as_ref()?;
        d.client.get_job(&autobuilder_api::JobId::from(job)).ok()?.log_path
    })
}

/// An attempt row and its log path: the only part of an attempt read that needs the journal.
pub(crate) fn locate_attempt(
    ctx: &Context<'_>,
    args: &Value,
) -> Result<(crate::rows::Attempt, Option<String>), String> {
    let id_str = arg_string(args, "id")?;
    let attempt = ctx
        .journal
        .get_attempt(&AttemptId::from(id_str.as_str()))
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let log_path = attempt_log_path(ctx, &attempt);
    Ok((attempt, log_path))
}

/// The journal-free half of an attempt read, run after the journal is released.
pub(crate) type AttemptIo = fn(&crate::rows::Attempt, Option<&str>, &Value) -> Result<Value, String>;

pub(crate) fn tool_attempt_log_tail(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let (attempt, log_path) = locate_attempt(ctx, args)?;
    attempt_log_read(&attempt, log_path.as_deref(), args)
}

pub(crate) fn attempt_log_read(
    attempt: &crate::rows::Attempt,
    log_path: Option<&str>,
    args: &Value,
) -> Result<Value, String> {
    use std::io::{Read, Seek, SeekFrom};
    const DEFAULT_BYTES: u64 = 4096;
    const MAX_BYTES: u64 = 262_144;

    // The HTTP route forwards its query parameters as strings.
    let num = |key: &str| args.get(key).and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()));
    let bytes_req: u64 = num("bytes").unwrap_or(DEFAULT_BYTES).min(MAX_BYTES);
    let from_head = super::opt_arg_string(args, "from").as_deref() == Some("head");
    let Some(log_path) = log_path else {
        return Ok(json!({
            "id": attempt.id,
            "log_path": null,
            "bytes_returned": 0,
            "truncated": false,
            "text": "",
            "note": "attempt has no log_path recorded: not dispatched yet, or its job is not known to the dispatcher",
        }));
    };
    let mut file = match std::fs::File::open(log_path) {
        Ok(f) => f,
        Err(e) => {
            let note = if e.kind() == std::io::ErrorKind::NotFound {
                format!("open: {e} -- the dispatcher deletes finished jobs' logs after its log_retention_days")
            } else {
                format!("open: {e}")
            };
            return Ok(json!({
                "id": attempt.id,
                "log_path": log_path,
                "bytes_returned": 0,
                "truncated": false,
                "text": "",
                "note": note,
            }));
        }
    };
    if let Some(pattern) = super::opt_arg_string(args, "grep") {
        let context = num("context").unwrap_or(2).min(20) as usize;
        return grep_log(&attempt.id, log_path, &mut file, &pattern, context, GREP_MAX_BYTES);
    }
    let size = file.metadata().map_err(|e| format!("metadata: {e}"))?.len();
    let start = if from_head { 0 } else { size.saturating_sub(bytes_req) };
    let end = if from_head { bytes_req.min(size) } else { size };
    file.seek(SeekFrom::Start(start)).map_err(|e| format!("seek: {e}"))?;
    let mut buf = Vec::with_capacity((end - start) as usize);
    file.take(end - start).read_to_end(&mut buf).map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&buf).to_string();
    Ok(json!({
        "id": attempt.id,
        "log_path": log_path,
        "size": size,
        "bytes_returned": buf.len(),
        "truncated": start > 0 || end < size,
        "text": text,
    }))
}

const GREP_MAX_BYTES: u64 = 256 << 20;

/// The lines of a log matching `pattern` (a regex), each with `context`
/// lines around it and its 1-based line number, at most 200 matches.
/// Streamed, and only the first `max_bytes` of the log are searched.
fn grep_log(
    id: &AttemptId,
    log_path: &str,
    file: &mut std::fs::File,
    pattern: &str,
    context: usize,
    max_bytes: u64,
) -> Result<Value, String> {
    use std::io::{BufRead, Read};
    const MAX_MATCHES: usize = 200;
    let re = regex::Regex::new(pattern).map_err(|e| format!("grep: {e}"))?;
    let mut reader = std::io::BufReader::new(file).take(max_bytes);
    let mut raw = Vec::new();
    let mut before: std::collections::VecDeque<(usize, String)> = std::collections::VecDeque::new();
    let (mut lines, mut hits, mut shown, mut after) = (0usize, 0usize, 0usize, 0usize);
    let mut last_printed: Option<usize> = None;
    let mut out = String::new();
    let emit = |out: &mut String, n: usize, sep: &str, line: &str| out.push_str(&format!("{}{sep}{line}\n", n + 1));
    loop {
        raw.clear();
        if reader.read_until(b'\n', &mut raw).map_err(|e| format!("read: {e}"))? == 0 {
            break;
        }
        let body = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        let line = String::from_utf8_lossy(body);
        let n = lines;
        lines += 1;
        let hit = re.is_match(&line);
        hits += usize::from(hit);
        if hit && shown < MAX_MATCHES {
            shown += 1;
            let first = before.front().map_or(n, |(m, _)| *m);
            if !out.is_empty() && last_printed.is_none_or(|l| first > l + 1) {
                out.push_str("--\n");
            }
            for (m, l) in before.drain(..) {
                emit(&mut out, m, "-", &l);
            }
            emit(&mut out, n, ":", &line);
            last_printed = Some(n);
            after = context;
        } else if after > 0 {
            emit(&mut out, n, if hit { ":" } else { "-" }, &line);
            last_printed = Some(n);
            after -= 1;
        } else if context > 0 && shown < MAX_MATCHES {
            if before.len() == context {
                before.pop_front();
            }
            before.push_back((n, line.into_owned()));
        }
    }
    let capped = reader.limit() == 0 && !reader.into_inner().fill_buf().map_err(|e| format!("read: {e}"))?.is_empty();
    let mut v = json!({
        "id": id,
        "log_path": log_path,
        "lines": lines,
        "matches": hits,
        "truncated": hits > MAX_MATCHES || capped,
        "text": out,
    });
    if capped {
        v["note"] = json!(format!("only the first {max_bytes} bytes of the log were searched"));
    }
    Ok(v)
}

pub(crate) fn tool_proposal_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<ProposalState>(args, ProposalState::Pending)?;
    let rows = match filter {
        Some(s) => journal
            .list_proposals_by_state(s)
            .map_err(|e| format!("sqlite: {e}"))?,
        None => {
            let mut all = Vec::new();
            for s in [
                ProposalState::Pending,
                ProposalState::Approved,
                ProposalState::Rejected,
                ProposalState::Withdrawn,
            ] {
                all.extend(
                    journal
                        .list_proposals_by_state(s)
                        .map_err(|e| format!("sqlite: {e}"))?,
                );
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            all
        }
    };
    let closure = closure_arg(journal, args)?;
    let brief = args.get("brief").is_some_and(|v| v == true || v == "true" || v == "1");
    let mut proposals: Vec<Value> = Vec::new();
    for p in rows {
        let target = match (&closure, brief) {
            (None, false) => None,
            _ => journal.get_target(&p.target_id).map_err(|e| format!("sqlite: {e}"))?,
        };
        if let Some(c) = &closure {
            if target.as_ref().is_none_or(|t| &t.closure_id != c) {
                continue;
            }
        }
        let mut row = json!({
            "id": p.id,
            "target_id": p.target_id,
            "winning_attempt_id": p.winning_attempt_id,
            "state": p.state.as_str(),
            "created_at": p.created_at,
            "decided_at": p.decided_at,
            "decided_by": p.decided_by,
        });
        if brief {
            row["target_name"] = json!(target.map(|t| t.name));
        } else {
            row["rationale"] = json!(p.rationale);
            row["decision_note"] = json!(p.decision_note);
        }
        proposals.push(row);
    }
    Ok(page("proposals", proposals, args))
}

pub(crate) fn tool_proposal_inspect(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let id_str = arg_string(args, "id")?;
    let id = ProposalId::from(id_str.as_str());
    let p = journal
        .get_proposal(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("proposal {id_str:?} not found"))?;
    let target = journal
        .get_target(&p.target_id)
        .map_err(|e| format!("sqlite: {e}"))?;
    let attempt = journal
        .get_attempt(&p.winning_attempt_id)
        .map_err(|e| format!("sqlite: {e}"))?;
    let closure_registry = closure_registry_for_target(journal, &p.target_id);
    let roots = diff_roots(ctx, closure_registry.as_deref());
    let diff = match crate::proposal_diff::build_proposal_diff(journal, &roots, &id) {
        Ok(d) => serde_json::to_value(&d).unwrap_or(Value::Null),
        Err(e) => json!({ "error": e }),
    };
    Ok(json!({
        "id": p.id,
        "target_id": p.target_id,
        "winning_attempt_id": p.winning_attempt_id,
        "rationale": p.rationale,
        "state": p.state.as_str(),
        "created_at": p.created_at,
        "decided_at": p.decided_at,
        "decided_by": p.decided_by,
        "decision_note": p.decision_note,
        "target_snapshot": target.map(|t| json!({
            "id": t.id,
            "name": t.name,
            "state": t.state.as_str(),
            "closure_id": t.closure_id,
        })),
        "winning_attempt_snapshot": attempt.map(|a| json!({
            "id": a.id,
            "verdict": a.verdict.map(|v| v.as_str()),
            "recipe_path": a.recipe_path,
            "run_id": a.run_id,
            "finished_at": a.finished_at,
        })),
        "diff": diff,
    }))
}

pub(crate) fn tool_build_floor(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let repo = args.get("repo").and_then(Value::as_str);
    let floor = match (&ctx.dispatcher, &ctx.floor_fetch) {
        (Some(d), _) => d
            .client
            .build_floor(Some(repo.unwrap_or(&d.stage_repo)))
            .map_err(|e| e.to_string())?,
        (None, Some(fetch)) => fetch(repo)?,
        (None, None) => {
            return Err("no dispatcher configured; the build floor is unavailable".to_string());
        }
    };
    // `full` is designer-api's query for `designer lint`'s check_floor.
    if args.get("full").and_then(Value::as_bool) == Some(true) {
        return serde_json::to_value(&floor).map_err(|e| e.to_string());
    }
    Ok(floor.compact())
}

pub(crate) fn tool_block_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<BlockState>(args, BlockState::Open)?;
    let rows = match filter {
        Some(s) => journal
            .list_blocks_by_state(s)
            .map_err(|e| format!("sqlite: {e}"))?,
        None => {
            let mut all = Vec::new();
            for s in [BlockState::Open, BlockState::Resolved, BlockState::Withdrawn] {
                all.extend(
                    journal
                        .list_blocks_by_state(s)
                        .map_err(|e| format!("sqlite: {e}"))?,
                );
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            all
        }
    };
    let closure = closure_arg(journal, args)?;
    let blocks: Vec<Value> = rows
        .into_iter()
        .filter(|b| {
            let Some(c) = &closure else { return true };
            b.closure_id.as_ref() == Some(c)
                || b.target_id.as_ref().is_some_and(|t| {
                    journal.get_target(t).ok().flatten().is_some_and(|t| &t.closure_id == c)
                })
        })
        .map(|b| {
            json!({
                "id": b.id,
                "target_id": b.target_id,
                "closure_id": b.closure_id,
                "kind": b.kind.as_str(),
                "summary": b.summary,
                "state": b.state.as_str(),
                "created_at": b.created_at,
                "waiting_for_target_id": b.waiting_for_target_id,
            })
        })
        .collect();
    Ok(page("blocks", blocks, args))
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::{Value, json};

    use crate::id::ClosureId;
    use crate::journal::Journal;
    use crate::mcp::test_support::*;
    use crate::model::{BlockKind, ClosureState, TargetState};
    use crate::rows::{NewAttempt, NewBlock};

    fn seed_metric(j: &Journal, c: &ClosureId, name: &str, passed: i64, failed: i64) {
        j.record_build_metric(&crate::rows::NewBuildMetric {
            closure_id: c.clone(),
            recipe_name: name.into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            passed,
            failed,
            skipped: 0,
            errored: 0,
            xfailed: 0,
            status: "ran".into(),
            extra_json: None,
        })
        .unwrap();
    }

    #[test]
    fn closure_test_diff_classifies_movers_and_omits_unchanged() {
        let j = fresh();
        let base = seed_closure(&j, "base");
        let next = seed_closure(&j, "next");
        seed_metric(&j, &base, "zlib", 10, 0);
        seed_metric(&j, &next, "zlib", 8, 2); // regression
        seed_metric(&j, &base, "openssl", 5, 0);
        seed_metric(&j, &next, "openssl", 5, 0); // unchanged -> omitted
        seed_metric(&j, &next, "curl", 3, 0); // new

        let args = json!({ "baseline": "base", "current": "next" });
        let out = tool_closure_test_diff(&j, &args).expect("diff");

        assert_eq!(out["summary"]["regressions"], 1);
        assert_eq!(out["summary"]["new"], 1);
        assert_eq!(out["summary"]["removed"], 0);
        let pkgs = out["packages"].as_array().unwrap();
        // openssl (unchanged) is omitted: only zlib + curl moved.
        assert_eq!(pkgs.len(), 2);
        let zlib = pkgs.iter().find(|p| p["name"] == "zlib").unwrap();
        assert_eq!(zlib["kind"], "regression");
        assert_eq!(zlib["baseline"]["passed"], 10);
        assert_eq!(zlib["current"]["failed"], 2);
    }

    #[test]
    fn closure_test_diff_counts_new_errors_and_a_broken_suite_as_regressions() {
        let j = fresh();
        let base = seed_closure(&j, "base");
        let next = seed_closure(&j, "next");
        let metric = |c: &ClosureId, name: &str, errored: i64, status: &str| {
            j.record_build_metric(&crate::rows::NewBuildMetric {
                closure_id: c.clone(),
                recipe_name: name.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
                passed: 0,
                failed: 0,
                skipped: 0,
                errored,
                xfailed: 0,
                status: status.into(),
                extra_json: None,
            })
            .unwrap();
        };
        metric(&base, "crashy", 0, "ran");
        metric(&next, "crashy", 12, "ran");
        metric(&base, "hung", 0, "ran");
        metric(&next, "hung", 0, "timed_out");
        metric(&base, "fixed", 0, "failed_to_run");
        metric(&next, "fixed", 0, "ran");

        let out = tool_closure_test_diff(&j, &json!({ "baseline": "base", "current": "next" }))
            .unwrap();
        let kind = |n: &str| {
            out["packages"].as_array().unwrap().iter().find(|p| p["name"] == n).unwrap()["kind"]
                .clone()
        };
        assert_eq!(kind("crashy"), "regression");
        assert_eq!(kind("hung"), "regression");
        assert_eq!(kind("fixed"), "improvement");
        assert_eq!(out["summary"]["regressions"], 2);
    }

    #[test]
    fn closure_test_diff_unknown_closure_errors() {
        let j = fresh();
        seed_closure(&j, "base");
        let args = json!({ "baseline": "base", "current": "ghost" });
        assert!(tool_closure_test_diff(&j, &args).is_err());
    }

    #[test]
    fn closure_list_returns_per_state_counts() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let a = seed_target(&j, &c, "a");
        let b = seed_target(&j, &c, "b");
        let _d = seed_target(&j, &c, "d");
        j.advance_target_state(&a, TargetState::Building).unwrap();
        j.advance_target_state(&b, TargetState::Proposed).unwrap();
        let resp = handle_line(
            &Context::read_only(&j),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"closure_list"}}"#,
        )
        .unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        let closures = payload["closures"].as_array().unwrap();
        assert_eq!(closures.len(), 1);
        let entry = &closures[0];
        assert_eq!(entry["name"], "stage1-core");
        let counts = &entry["target_counts"];
        assert_eq!(counts["pending"], 1);
        assert_eq!(counts["building"], 1);
        assert_eq!(counts["proposed"], 1);
        assert_eq!(counts["promoted"], 0);
    }

    #[test]
    fn closure_list_rows_are_closure_json_plus_counts_and_only_reapable_closures_are_planned() {
        let j = fresh();
        let active = seed_closure(&j, "active");
        seed_target(&j, &active, "a");
        seed_closure(&j, "done");
        seed_closure(&j, "reaped");
        let all = [ClosureState::Active, ClosureState::Paused];
        j.set_closure_state("done", ClosureState::Completed, &all, Some("shipped")).unwrap();
        j.set_closure_state("reaped", ClosureState::Completed, &all, None).unwrap();
        j.mark_closure_reaped("reaped").unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        let ctx = ctx_with_data_dirs(&j, dirs);
        let planned = std::cell::RefCell::new(Vec::new());
        let plan = |_: &crate::layout::DataDirs, _: &Journal, name: &str| {
            planned.borrow_mut().push(name.to_string());
            Ok(crate::reap::ReclaimPlan {
                closure: name.into(),
                state: "completed".into(),
                reaped: false,
                eligible: true,
                targets: 0,
                attempts: 0,
                bytes: 7,
            })
        };
        let v = closure_list_filtered(&ctx, &Value::Null, &plan).unwrap();
        assert_eq!(*planned.borrow(), ["done"]);

        let rows = v["closures"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for row in rows {
            let name = row["name"].as_str().unwrap();
            let mut want = closure_json(&j.closure_by_name(name).unwrap().unwrap());
            want["target_counts"] = Value::Object(zero_target_counts());
            want["reclaimable_bytes"] = json!(if name == "done" { 7 } else { 0 });
            if name == "active" {
                want["target_counts"]["pending"] = json!(1);
            }
            assert_eq!(row, &want, "{name}");
        }
        assert_eq!(rows[1]["note"], "shipped");
        assert!(rows[0].as_object().unwrap().contains_key("registry"));

        let none = closure_list_filtered(&Context::read_only(&j), &Value::Null, &plan).unwrap();
        assert!(none["closures"].as_array().unwrap().iter().all(|r| r["reclaimable_bytes"].is_null()));
        assert_eq!(planned.borrow().len(), 1);
    }

    #[test]
    fn closure_list_plans_only_the_rows_it_returns() {
        let j = fresh();
        let all = [ClosureState::Active, ClosureState::Paused];
        for n in ["c1", "c2", "c3"] {
            seed_closure(&j, n);
            j.set_closure_state(n, ClosureState::Completed, &all, None).unwrap();
        }
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_data_dirs(&j, crate::layout::DataDirs::at(tmp.path()));
        let planned = std::cell::RefCell::new(Vec::new());
        let plan = |_: &crate::layout::DataDirs, _: &Journal, name: &str| {
            planned.borrow_mut().push(name.to_string());
            Err(Error::Io(std::io::Error::other("no store")))
        };
        let v = closure_list_filtered(&ctx, &json!({ "limit": 1 }), &plan).unwrap();
        assert_eq!((v["total"].clone(), v["truncated"].clone()), (json!(3), json!(true)));
        let rows = v["closures"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(*planned.borrow(), [rows[0]["name"].as_str().unwrap()]);
    }

    #[test]
    fn target_inspect_returns_ladder() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let t = seed_target(&j, &c, "m4");
        let a1 = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: r#"{"k":"v"}"#.into(),
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_finish(&a1, crate::model::AttemptVerdict::Pass, Some("ok"), None).unwrap();
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"target_inspect","arguments":{{"id":{:?}}}}}}}"#,
            t.as_str()
        );
        let resp = handle_line(&Context::read_only(&j), &req).unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        assert_eq!(payload["name"], "m4");
        let attempts = payload["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0]["verdict"], "pass");
        assert_eq!(attempts[0]["error_excerpt"], "ok");
    }

    #[test]
    fn target_inspect_unknown_id_returns_tool_error_not_jsonrpc_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"target_inspect","arguments":{"id":"01KAB000000000000000000000"}}}"#;
        let resp = handle_line(&Context::read_only(&j), req).unwrap();
        let v = parse_response(&resp);
        // tools/call always returns a successful envelope; tool
        // errors live inside isError=true.
        assert!(v["error"].is_null());
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    #[test]
    fn block_inspect_includes_target_snapshot() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let t = seed_target(&j, &c, "flex");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "configure fails".into(),
            detail: "stack..".into(),
            attempts_ladder: r#"["01KZZ000000000000000000000"]"#.into(),
            waiting_for_target_id: None,
        }).unwrap();
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"block_inspect","arguments":{{"id":{:?}}}}}}}"#,
            b.as_str()
        );
        let resp = handle_line(&Context::read_only(&j), &req).unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        assert_eq!(payload["kind"], "novel_failure");
        assert_eq!(payload["state"], "open");
        assert_eq!(payload["target_snapshot"]["name"], "flex");
        assert_eq!(payload["target_snapshot"]["state"], "blocked");
    }

    #[test]
    fn closure_status_returns_counts_and_open_blocks() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let a = seed_target(&j, &c, "a");
        let _b = seed_target(&j, &c, "b");
        j.advance_target_state(&a, TargetState::Building).unwrap();
        let _block = j.open_block(&NewBlock {
            target_id: Some(a.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let v = call(&j, "closure_status", json!({ "name": "stage1-core" }));
        let body = payload(&v);
        assert_eq!(body["name"], "stage1-core");
        assert_eq!(body["target_counts"]["pending"], 1);
        assert_eq!(body["target_counts"]["blocked"], 1);
        let open_blocks = body["open_blocks"].as_array().unwrap();
        assert_eq!(open_blocks.len(), 1);
        assert_eq!(open_blocks[0]["kind"], "novel_failure");
        assert_eq!(open_blocks[0]["target_name"], "a");
    }

    #[test]
    fn closure_status_reports_each_plans_progress() {
        let j = fresh();
        let c = seed_closure(&j, "plan");
        let waiting = seed_target(&j, &c, "waiting");
        let done = seed_target(&j, &c, "done");
        let gone = seed_target(&j, &c, "gone");
        let other = seed_target(&j, &c, "other");
        let _unplanned = seed_target(&j, &c, "unplanned");
        for t in [&waiting, &done, &gone] {
            j.set_target_plan_id(t, "rustplan:abc").unwrap();
        }
        j.set_target_plan_id(&other, "rustplan:def").unwrap();
        j.advance_target_state(&waiting, TargetState::Proposed).unwrap();
        j.advance_target_state(&done, TargetState::Promoted).unwrap();
        j.advance_target_state(&gone, TargetState::Abandoned).unwrap();
        j.advance_target_state(&other, TargetState::Accepted).unwrap();

        let body = payload(&call(&j, "closure_status", json!({ "name": "plan" })));
        assert_eq!(
            body["plans"],
            json!([
                { "plan_id": "rustplan:abc", "members": 2, "decided": 1, "abandoned": 1,
                  "complete": false, "waiting_on": ["waiting"] },
                { "plan_id": "rustplan:def", "members": 1, "decided": 1, "abandoned": 0,
                  "complete": true, "waiting_on": [] },
            ])
        );
    }

    #[test]
    fn closure_status_lists_dispatched_unfinished_attempts() {
        let j = fresh();
        let c = seed_closure(&j, "c");
        let t = seed_target(&j, &c, "m4");
        let new = NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        };
        let running = j.insert_attempt(&new).unwrap();
        j.attempt_set_dispatch(&running, "R1", Some("J1")).unwrap();
        let _undispatched = j.insert_attempt(&new).unwrap();

        let body = payload(&call(&j, "closure_status", json!({ "name": "c" })));
        let in_flight = body["in_flight"].as_array().unwrap();
        assert_eq!(in_flight.len(), 1);
        assert_eq!(in_flight[0]["target_name"], "m4");
        assert_eq!(in_flight[0]["job_id"], "J1");
        assert_eq!(in_flight[0]["job_state"], Value::Null, "no dispatcher to ask");
    }

    #[test]
    fn job_activity_names_a_repo_wait_only_while_it_is_the_latest_step() {
        let fetching = "worker: assembling sysroot from Common\n\
                        worker: repo cache: fetching 812 payload(s), 3.1 GiB, on demand from Base\n\
                        some tool output\n";
        assert_eq!(
            job_activity(fetching).as_deref(),
            Some("repo cache: fetching 812 payload(s), 3.1 GiB, on demand from Base")
        );
        assert_eq!(
            job_activity("worker: waiting for another job to assemble this floor\n").as_deref(),
            Some("waiting for another job to assemble this floor")
        );
        let moved_on = format!("{fetching}worker: fetched 812 payload(s), 1 bytes, on demand from Base\n");
        assert_eq!(job_activity(&moved_on), None);
        assert_eq!(job_activity(""), None);
    }

    #[test]
    fn closure_status_unknown_name_is_tool_error() {
        let j = fresh();
        let v = call(&j, "closure_status", json!({ "name": "missing" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn attempt_inspect_returns_full_row() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: r#"{"k":"v"}"#.into(),
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_set_dispatch(&a, "01KAB000000000000000000000", None).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, Some("ok"), Some("/log"))
            .unwrap();
        let v = call(&j, "attempt_inspect", json!({ "id": a.as_str() }));
        let body = payload(&v);
        assert_eq!(body["verdict"], "pass");
        assert_eq!(body["run_id"], "01KAB000000000000000000000");
        assert_eq!(body["log_path"], "/log");
        assert_eq!(body["budget_class"], "default");
        // The review diff rides along: no canonical root in this
        // read-only ctx -> "new", and the mutation chain is present.
        assert_eq!(body["diff"]["kind"], "new");
        assert_eq!(body["diff"]["target_name"], "m4");
        assert_eq!(body["diff"]["mutation_chain"].as_array().unwrap().len(), 1);
        assert!(body["diff"]["mutation_chain"][0]["mutation"]
            .as_str()
            .unwrap()
            .contains("\"k\":\"v\""));
    }

    #[test]
    fn attempt_log_tail_with_no_log_path_returns_note() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        let v = call(&j, "attempt_log_tail", json!({ "id": a.as_str() }));
        let body = payload(&v);
        assert!(body["log_path"].is_null());
        assert_eq!(body["text"], "");
        assert!(body["note"].as_str().unwrap().starts_with("attempt has no log_path recorded"));
    }

    #[test]
    fn attempt_log_tail_reads_last_bytes_of_real_file() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("attempt.log");
        let mut f = std::fs::File::create(&log).unwrap();
        // Write 10 KiB of distinct content; ask for last 256 bytes.
        for i in 0..10240u32 {
            write!(f, "{}", (b'A' + (i % 26) as u8) as char).unwrap();
        }
        drop(f);

        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        j.attempt_finish(
            &a,
            crate::model::AttemptVerdict::FailCompile,
            None,
            Some(log.to_str().unwrap()),
        ).unwrap();
        let v = call(
            &j,
            "attempt_log_tail",
            json!({ "id": a.as_str(), "bytes": 256 }),
        );
        let body = payload(&v);
        assert_eq!(body["bytes_returned"], 256);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["text"].as_str().unwrap().len(), 256);
    }

    #[test]
    fn proposal_list_defaults_to_pending() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&crate::rows::NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        // Approve via the journal so we have one proposal in
        // non-pending state for the all-state test below.
        // (Re-create a second proposal that stays pending.)
        let _ = j.decide_proposal(&p, crate::model::ProposalState::Approved, "auke", None).unwrap();

        let v = call(&j, "proposal_list", json!({}));
        let body = payload(&v);
        assert_eq!(body["proposals"].as_array().unwrap().len(), 0);

        let v = call(&j, "proposal_list", json!({ "state": "all" }));
        let body = payload(&v);
        let names: Vec<&str> = body["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["state"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["approved"]);

        let v = call(&j, "proposal_list", json!({ "state": "approved" }));
        let body = payload(&v);
        assert_eq!(body["proposals"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn proposal_inspect_includes_target_and_attempt_snapshots() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p = j.propose_promotion(&crate::rows::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a.clone(),
            rationale: "27 attempts; clean".into(),
        }).unwrap();
        let v = call(&j, "proposal_inspect", json!({ "id": p.as_str() }));
        let body = payload(&v);
        assert_eq!(body["state"], "pending");
        assert_eq!(body["target_snapshot"]["name"], "m4");
        assert_eq!(body["winning_attempt_snapshot"]["verdict"], "pass");
    }

    #[test]
    fn block_list_filters_state() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t1 = seed_target(&j, &c, "a");
        let t2 = seed_target(&j, &c, "b");
        let b1 = j.open_block(&NewBlock {
            target_id: Some(t1),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "1".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let _b2 = j.open_block(&NewBlock {
            target_id: Some(t2),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "2".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        j.resolve_block(&b1, "auke", "fixed").unwrap();

        let v = call(&j, "block_list", json!({}));
        let body = payload(&v);
        assert_eq!(body["blocks"].as_array().unwrap().len(), 1);
        let v = call(&j, "block_list", json!({ "state": "resolved" }));
        let body = payload(&v);
        assert_eq!(body["blocks"].as_array().unwrap().len(), 1);
        let v = call(&j, "block_list", json!({ "state": "all" }));
        let body = payload(&v);
        assert_eq!(body["blocks"].as_array().unwrap().len(), 2);
    }

    /// An attempt whose log is `text`, in `dir`.
    fn attempt_with_log(j: &Journal, dir: &std::path::Path, text: &str) -> String {
        let c = seed_closure(j, "logs");
        let t = seed_target(j, &c, "p");
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t,
                parent_id: None,
                recipe_path: "/r".into(),
                mutation: String::new(),
                budget_class: None,
            })
            .unwrap();
        let log = dir.join("job.log");
        std::fs::write(&log, text).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::FailCompile, None, Some(log.to_str().unwrap()))
            .unwrap();
        a.to_string()
    }

    #[test]
    fn attempt_log_reads_the_head_and_greps_with_context() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let log: String = (1..=50).map(|n| format!("line {n}\n")).collect::<String>()
            + "probe selected: meson\n"
            + &(52..=100).map(|n| format!("line {n}\n")).collect::<String>()
            + "error: boom\nline 102\n";
        let id = attempt_with_log(&j, tmp.path(), &log);

        let head = payload(&call(&j, "attempt_log_tail", json!({ "id": id, "from": "head", "bytes": 14 })));
        assert_eq!(head["text"], "line 1\nline 2\n");
        assert_eq!(head["truncated"], true);

        let tail = payload(&call(&j, "attempt_log_tail", json!({ "id": id, "bytes": 9 })));
        assert_eq!(tail["text"], "line 102\n");

        let g = payload(&call(&j, "attempt_log_tail", json!({ "id": id, "grep": "^(probe selected|error):", "context": 1 })));
        assert_eq!(g["matches"], 2);
        assert_eq!(g["text"], "50-line 50\n51:probe selected: meson\n52-line 52\n--\n100-line 100\n101:error: boom\n102-line 102\n");

        let bad = call(&j, "attempt_log_tail", json!({ "id": id, "grep": "(" }));
        assert_eq!(bad["result"]["isError"], true);
    }

    #[test]
    fn grep_marks_a_hit_inside_another_hits_context_as_a_match() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let id = attempt_with_log(&j, tmp.path(), "a\nHIT1\nHIT2\nb\nc\n");
        let g = payload(&call(&j, "attempt_log_tail", json!({ "id": id, "grep": "HIT", "context": 1 })));
        assert_eq!(g["matches"], 2);
        assert_eq!(g["text"], "1-a\n2:HIT1\n3:HIT2\n4-b\n");
    }

    #[test]
    fn grep_searches_only_the_first_max_bytes_of_a_log() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("job.log");
        std::fs::write(&log, "error: one\r\nfiller\nerror: two").unwrap();
        let id = AttemptId::from("a");
        let grep = |max: u64| {
            let mut f = std::fs::File::open(&log).unwrap();
            grep_log(&id, "job.log", &mut f, "^error", 0, max).unwrap()
        };
        let whole = grep(1 << 20);
        assert_eq!((whole["matches"].clone(), whole["lines"].clone()), (json!(2), json!(3)));
        assert_eq!(whole["text"], "1:error: one\n--\n3:error: two\n");
        assert_eq!(whole["truncated"], false);
        assert!(whole.get("note").is_none());
        let exact = grep(std::fs::metadata(&log).unwrap().len());
        assert_eq!(exact["truncated"], false, "{exact}");
        let capped = grep(12);
        assert_eq!(capped["matches"], 1);
        assert_eq!(capped["truncated"], true);
        assert!(capped["note"].as_str().unwrap().contains("first 12 bytes"), "{capped}");
    }

    #[test]
    fn a_reaped_log_says_why_it_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let id = attempt_with_log(&j, tmp.path(), "x\n");
        std::fs::remove_file(tmp.path().join("job.log")).unwrap();
        let v = payload(&call(&j, "attempt_log_tail", json!({ "id": id })));
        assert!(v["note"].as_str().unwrap().contains("log_retention_days"), "{v}");
    }

    #[test]
    fn list_tools_narrow_to_a_closure_and_page_newest_first() {
        let j = fresh();
        let x = seed_closure(&j, "x");
        let y = seed_closure(&j, "y");
        for (c, n) in [(&x, "a"), (&x, "b"), (&y, "c")] {
            let t = seed_target(&j, c, n);
            j.open_block(&NewBlock {
                target_id: Some(t),
                closure_id: None,
                kind: BlockKind::NovelFailure,
                summary: n.into(),
                detail: String::new(),
                attempts_ladder: "[]".into(),
                waiting_for_target_id: None,
            })
            .unwrap();
        }
        let body = payload(&call(&j, "block_list", json!({ "closure": "x" })));
        assert_eq!(body["blocks"].as_array().unwrap().len(), 2);
        assert_eq!(body["total"], 2);
        let body = payload(&call(&j, "block_list", json!({ "limit": 1 })));
        assert_eq!(body["blocks"].as_array().unwrap().len(), 1);
        assert_eq!((body["total"].clone(), body["truncated"].clone()), (json!(3), json!(true)));
        let body = payload(&call(&j, "closure_list", json!({ "name": "y" })));
        assert_eq!(body["closures"].as_array().unwrap().len(), 1);
        let v = call(&j, "block_list", json!({ "closure": "nope" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn block_list_invalid_state_is_tool_error() {
        let j = fresh();
        let v = call(&j, "block_list", json!({ "state": "frozen" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn diff_roots_resolve_baseline_from_per_closure_stage_repo() {
        use std::path::Path;
        let j = fresh();
        let registries = vec![
            crate::config::TestRegistry {
                name: "base".into(),
                root: "/data/recipes/base".into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
            crate::config::TestRegistry {
                name: "common".into(),
                root: "/data/recipes/common".into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
        ];
        let ctx = Context::read_only(&j)
            .with_canonical_root("/data/recipes/base")
            .with_stage_root("/data/repo/Base")
            .with_registry_set(crate::config::test_set(&registries, None))
            .with_stage_repo_roots(vec![
                ("base".into(), std::path::PathBuf::from("/data/repo/Base")),
                ("common".into(), std::path::PathBuf::from("/data/repo/Common")),
            ]);

        // A common closure's inspect diff names common and reads its
        // baseline pkg-meta from repo/Common, not the default repo/Base.
        let r = diff_roots(&ctx, Some("common"));
        assert_eq!(r.registry_name, Some("common"));
        assert_eq!(r.canonical_root, Some(Path::new("/data/recipes/common")));
        assert_eq!(r.stage_repo_name, Some("Common"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Common")));

        // No explicit registry -> the set default (first entry, base).
        let r = diff_roots(&ctx, None);
        assert_eq!(r.registry_name, Some("base"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Base")));

        // A single-registry instance (empty set) keeps the basename-
        // derived defaults regardless of the closure's registry.
        let ctx2 = Context::read_only(&j)
            .with_canonical_root("/r/dev")
            .with_stage_root("/repo/stage-dev");
        let r = diff_roots(&ctx2, Some("anything"));
        assert_eq!(r.registry_name, Some("dev"));
        assert_eq!(r.stage_repo_name, Some("stage-dev"));
        assert_eq!(r.stage_root, Some(Path::new("/repo/stage-dev")));
    }

}
