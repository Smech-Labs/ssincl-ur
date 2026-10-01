//! Emergency maintenance: taking a repo out of the build graph and removing
//! it, including the operations the converge gate refuses.
//!
//! The dispatcher gates every resolution-affecting layout mutation while a
//! repo in its blast radius is converging (see `dispatcher::converge_gate`),
//! and `?override=true` is the escape hatch. A repo whose convergence is
//! itself stuck is therefore unreachable from any UI that cannot set that
//! flag: the thing blocking the change is the thing the change would stop.
//! That is what this module exists for.

use crate::client::{Converge, InFlight, MaintApi, RepoPatch, Snapshot, Watch};
use crate::error::Error;

/// One repo as maintenance sees it: its routing, plus the two things that
/// decide whether an operation on it will be refused -- what floors on it,
/// and what is building into its blast radius.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoState {
    pub name: String,
    pub federated: bool,
    pub realizes: Option<String>,
    pub primary: bool,
    pub floor: Option<String>,
    pub scratch_floor: bool,
    pub watch: Watch,
    /// Repos whose `buildroot_repo` names this one. Each is a hard barrier
    /// to deletion that no override bypasses.
    pub floor_for: Vec<String>,
    /// Running or pending jobs whose run targets this repo.
    pub in_flight: Vec<InFlight>,
    /// What the repo is doing, and why. `Health::Unknown` until the
    /// convergence status has been fetched -- it is expensive, so the list
    /// is usable before it arrives rather than blocking on it.
    pub health: Health,
    pub health_note: String,
}

/// What a repo is doing, as far as the daemon can say.
///
/// Every arm maps onto something `dispatcher::convergence` already
/// computes; none of it is inferred from timings or guessed at. In
/// particular "stuck" is not "has been running a while" -- it is "work
/// remains and nothing can start it", which the planner's own partition
/// answers exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Builds are running or queued into it.
    Working,
    /// Work remains and nothing can start it: a dependency cycle, or
    /// nothing buildable while recipes sit blocked or suppressed.
    Stuck,
    /// Work remains and the driver has not dispatched it yet.
    Waiting,
    /// Converged. Everything the registry asks for is built.
    Idle,
    /// The registry would not load.
    Error,
    /// Attached to a registry but holding no signing key, so it can never
    /// publish and the driver skips it.
    Keyless,
    /// Nothing converges into it -- it realizes no registry and is only a
    /// floor. Not a health state at all.
    Inert,
    /// The convergence status has not been fetched yet.
    Unknown,
}

impl Health {
    pub fn word(self) -> &'static str {
        match self {
            Health::Working => "working",
            Health::Stuck => "stuck",
            Health::Waiting => "waiting",
            Health::Idle => "idle",
            Health::Error => "error",
            Health::Keyless => "keyless",
            Health::Inert => "-",
            Health::Unknown => "?",
        }
    }
}

/// Decide one repo's health from its in-flight jobs and its convergence
/// status. Split out and pure so every rule is testable without a daemon.
pub fn health(realizes: Option<&str>, jobs: usize, c: Option<&Converge>) -> (Health, String) {
    if jobs > 0 {
        return (Health::Working, format!("{jobs} job(s) running or pending"));
    }
    if realizes.is_none() {
        return (
            Health::Inert,
            "realizes no registry, so nothing converges into it".to_string(),
        );
    }
    let Some(c) = c else {
        return (
            Health::Unknown,
            "convergence status not fetched".to_string(),
        );
    };
    if let Some(e) = &c.error {
        return (Health::Error, e.clone());
    }
    if c.unsigned_repo {
        return (
            Health::Keyless,
            "no signing key, so it cannot publish and the driver skips it".to_string(),
        );
    }
    if c.unrealized {
        return (Health::Inert, "the registry has no realizer".to_string());
    }
    if c.cycles > 0 {
        return (
            Health::Stuck,
            format!(
                "{} dependency cycle(s): these cannot converge without breaking a link dep",
                c.cycles
            ),
        );
    }
    if c.buildable == 0 && (c.blocked > 0 || c.suppressed > 0) {
        // Nothing can be dispatched, and work remains. Blocked recipes wait
        // on deps that will now never be built, and suppressed ones are held
        // out by the failure backoff.
        return (
            Health::Stuck,
            format!(
                "nothing buildable, {} blocked and {} suppressed by failure backoff",
                c.blocked, c.suppressed
            ),
        );
    }
    if c.buildable > 0 {
        return (
            Health::Waiting,
            format!(
                "{} buildable, not yet dispatched ({} built, {} blocked)",
                c.buildable, c.built, c.blocked
            ),
        );
    }
    (
        Health::Idle,
        format!("converged: {} built, nothing outstanding", c.built),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Clear `realizes`, `primary` and `buildroot_repo` in one patch: take
    /// the repo out of the build graph entirely.
    Detach,
    /// Remove the repo from the topology.
    Delete,
    /// Cancel every run currently building into this repo.
    Cancel,
    /// Turn every watch flag off.
    Quiesce,
    /// Turn every watch flag on.
    Resume,
}

impl Action {
    pub fn verb(self) -> &'static str {
        match self {
            Action::Detach => "detach",
            Action::Delete => "delete",
            Action::Cancel => "cancel",
            Action::Quiesce => "quiesce",
            Action::Resume => "resume",
        }
    }
}

pub fn survey(snap: &Snapshot, in_flight: &[InFlight], converge: &[Converge]) -> Vec<RepoState> {
    snap.repos
        .iter()
        .map(|r| {
            let jobs: Vec<InFlight> = in_flight
                .iter()
                .filter(|j| j.repo == r.name)
                .cloned()
                .collect();
            let c = converge.iter().find(|c| c.repo == r.name);
            let (health, health_note) = health(r.realizes.as_deref(), jobs.len(), c);
            RepoState {
                name: r.name.clone(),
                federated: r.federated(),
                realizes: r.realizes.clone(),
                primary: r.primary,
                floor: r.buildroot_repo.clone(),
                scratch_floor: r.scratch_floor,
                watch: r.watch,
                floor_for: snap
                    .repos
                    .iter()
                    .filter(|o| o.buildroot_repo.as_deref() == Some(r.name.as_str()))
                    .map(|o| o.name.clone())
                    .collect(),
                in_flight: jobs,
                health,
                health_note,
            }
        })
        .collect()
}

/// A maintenance operation that has passed preflight and has not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub repo: String,
    pub action: Action,
    /// One line: what this does.
    pub summary: String,
    /// Everything else it changes, or that the operator should weigh. Shown
    /// above the confirm, not after it.
    pub notes: Vec<String>,
    /// In-flight jobs the daemon's converge gate will cite when it refuses.
    /// Empty means the operation goes through ungated.
    pub blockers: Vec<InFlight>,
    /// The patch to send, for a patching action.
    pub patch: Option<RepoPatch>,
}

impl Plan {
    /// Whether the daemon will refuse this without `?override=true`.
    pub fn needs_override(&self) -> bool {
        !self.blockers.is_empty()
    }
}

/// The repos whose in-flight builds the converge gate will weigh: the repo
/// itself, plus everything that floors on it transitively. Mirrors
/// `dispatcher::converge_gate::affected_repos` for the single-repo case, so
/// the console can say up front what the daemon is about to say.
fn blast_radius(repo: &str, all: &[RepoState]) -> Vec<String> {
    let mut out = vec![repo.to_string()];
    let mut i = 0;
    while i < out.len() {
        let name = out[i].clone();
        for s in all {
            if s.floor.as_deref() == Some(name.as_str()) && !out.contains(&s.name) {
                out.push(s.name.clone());
            }
        }
        i += 1;
    }
    out
}

fn find<'a>(all: &'a [RepoState], repo: &str) -> Result<&'a RepoState, Error> {
    all.iter().find(|s| s.name == repo).ok_or_else(|| {
        let known: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
        Error::refused(format!(
            "{repo} is not in the topology. Known repos: {}",
            known.join(", ")
        ))
    })
}

/// Refuse when removing this repo's `realizes` would leave its registry
/// realized but with no primary.
///
/// `validate()` runs before the converge gate and rejects that outright, so
/// this is a refusal `override` cannot help with -- which is worth saying
/// plainly, because the operator reaching for override is reaching for it
/// after a refusal and will try it here too.
fn primary_left_behind(t: &RepoState, all: &[RepoState]) -> Result<(), Error> {
    if !t.primary {
        return Ok(());
    }
    let Some(reg) = t.realizes.as_deref() else {
        return Ok(());
    };
    let others: Vec<&str> = all
        .iter()
        .filter(|s| s.name != t.name && s.realizes.as_deref() == Some(reg))
        .map(|s| s.name.as_str())
        .collect();
    if others.is_empty() {
        return Ok(());
    }
    Err(Error::refused(format!(
        "{} is the primary realizer of registry '{reg}', and {} still \
         realizes it. Removing the primary would leave '{reg}' realized with \
         no primary, which the topology validator rejects before the converge \
         gate is even consulted -- override does not help. Take {} out first \
         (this same action, on that repo), or promote one of them to primary.",
        t.name,
        others.join(", "),
        others.join(", ")
    )))
}

/// Everything that must hold before a maintenance operation runs. Each
/// refusal names what to do instead.
pub fn plan(all: &[RepoState], repo: &str, action: Action) -> Result<Plan, Error> {
    let t = find(all, repo)?;
    let mut notes = Vec::new();

    let patch = match action {
        Action::Detach => {
            if t.realizes.is_none() && t.floor.is_none() {
                return Err(Error::refused(format!(
                    "{repo} already realizes no registry and has no floor; it \
                     is out of the build graph. Nothing to detach."
                )));
            }
            primary_left_behind(t, all)?;
            if let Some(reg) = &t.realizes {
                notes.push(format!("stops realizing registry '{reg}'"));
                let siblings = all
                    .iter()
                    .filter(|s| s.name != t.name && s.realizes.as_deref() == Some(reg.as_str()))
                    .count();
                if siblings == 0 {
                    notes.push(format!(
                        "'{reg}' is left with no realizer -- a valid draft \
                         registry, inert until something realizes it again"
                    ));
                }
            }
            if let Some(f) = &t.floor {
                // `realizes` and `buildroot_repo` are cleared together
                // deliberately: validate() requires a realizing repo to have a
                // floor, so clearing either one alone is rejected. That is why
                // clearing the floor "does not work" -- it cannot, on its own.
                notes.push(format!("clears its floor ({f})"));
            }
            if t.primary {
                notes.push("clears `primary`".to_string());
            }
            if !t.floor_for.is_empty() {
                notes.push(format!(
                    "stays the floor for {} -- detaching does not break that edge",
                    t.floor_for.join(", ")
                ));
            }
            Some(RepoPatch {
                realizes: Some(None),
                buildroot_repo: Some(None),
                primary: Some(false),
                ..Default::default()
            })
        }
        Action::Delete => {
            if !t.floor_for.is_empty() {
                return Err(Error::refused(format!(
                    "{repo} is the floor for {}. The daemon refuses to delete a \
                     live floor and override does not bypass that check -- it \
                     guards the graph, not the converge gate. Detach or delete \
                     {} first.",
                    t.floor_for.join(", "),
                    t.floor_for.join(", ")
                )));
            }
            primary_left_behind(t, all)?;
            notes.push("removes the repo from the topology".to_string());
            notes.push(
                "leaves its directory, TUF metadata and signing key on disk -- \
                 removing those is a separate, deliberate act"
                    .to_string(),
            );
            if t.scratch_floor {
                notes.push(
                    "is the scratch floor; scratch builds fall back to the \
                     `scratch_buildroot_repo` scalar until another is set"
                        .to_string(),
                );
            }
            None
        }
        Action::Cancel => {
            if t.in_flight.is_empty() {
                return Err(Error::refused(format!("nothing is building into {repo}.")));
            }
            let runs = distinct_runs(&t.in_flight);
            notes.push(format!(
                "cancels {} run(s) covering {} job(s)",
                runs.len(),
                t.in_flight.len()
            ));
            notes.push(
                "the daemon cancels the whole run a job belongs to, not the \
                 single job"
                    .to_string(),
            );
            notes.push(
                "the convergence driver may dispatch a fresh run on its next \
                 pass; detach the repo first if the goal is to stop it for good"
                    .to_string(),
            );
            None
        }
        Action::Quiesce | Action::Resume => {
            let on = action == Action::Resume;
            if (on && t.watch.all()) || (!on && !t.watch.any()) {
                return Err(Error::refused(format!(
                    "{repo}'s watch flags are already {}.",
                    if on { "on" } else { "off" }
                )));
            }
            notes.push(
                "watch flags steer the upstream/cve/bump watchers and the \
                 malware criterion. They do NOT gate convergence: a repo that \
                 realizes a registry keeps being converged with every flag \
                 off. Detach is what stops that."
                    .to_string(),
            );
            Some(RepoPatch {
                watch_upstream: Some(on),
                watch_cve: Some(on),
                watch_bump: Some(on),
                watch_malware: Some(on),
                ..Default::default()
            })
        }
    };

    // Watch-flag edits change nothing a build resolves against, so the daemon
    // never gates them; a cancel is not a layout mutation at all. Only the
    // routing changes carry a blast radius.
    let blockers = match action {
        Action::Detach | Action::Delete => {
            let radius = blast_radius(repo, all);
            all.iter()
                .filter(|s| radius.contains(&s.name))
                .flat_map(|s| s.in_flight.iter().cloned())
                .collect()
        }
        _ => Vec::new(),
    };

    let summary = match action {
        Action::Detach => format!("take {repo} out of the build graph"),
        Action::Delete => format!("remove {repo} from the topology"),
        Action::Cancel => format!("cancel every run building into {repo}"),
        Action::Quiesce => format!("turn {repo}'s watch flags off"),
        Action::Resume => format!("turn {repo}'s watch flags on"),
    };

    Ok(Plan {
        repo: repo.to_string(),
        action,
        summary,
        notes,
        blockers,
        patch,
    })
}

/// Run IDs in first-seen order. Cancelling one job cancels its whole run, so
/// this is the set of calls a cancel actually makes.
pub fn distinct_runs(jobs: &[InFlight]) -> Vec<&InFlight> {
    let mut seen: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for j in jobs {
        if !seen.contains(&j.run_id.as_str()) {
            seen.push(&j.run_id);
            out.push(j);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub repo: String,
    pub action: Action,
    /// Whether the converge gate was overridden to get this through.
    pub forced: bool,
    pub detail: String,
}

/// Run the plan. `force` sets `?override=true` on the layout mutation; it is
/// ignored for actions the gate never applies to.
///
/// `t` is the planned repo's state, re-read by the caller immediately before
/// this runs: a cancel needs the live job list, not the one preflight saw.
pub fn apply(
    plan: &Plan,
    t: &RepoState,
    api: &dyn MaintApi,
    force: bool,
) -> Result<Outcome, Error> {
    let detail = match plan.action {
        Action::Cancel => cancel_runs(t, api)?,
        Action::Delete => {
            api.delete_repo(&plan.repo, force)
                .map_err(|e| explain(e, force))?;
            format!("{} removed from the topology", plan.repo)
        }
        _ => {
            let patch = plan
                .patch
                .as_ref()
                .ok_or_else(|| Error::refused("this action has no patch".to_string()))?;
            api.patch_repo(&plan.repo, patch, force)
                .map_err(|e| explain(e, force))?;
            plan.summary.clone()
        }
    };
    Ok(Outcome {
        repo: plan.repo.clone(),
        action: plan.action,
        forced: force && plan.needs_override(),
        detail,
    })
}

/// Annotate the daemon's 409 with what it means here.
///
/// The dispatcher returns 409 for two unrelated refusals: the converge gate,
/// which `override` exists to bypass, and the topology validator, which runs
/// first and which `override` does not touch. Telling them apart from the
/// message is the difference between a second attempt that works and one that
/// fails identically -- and the local preflight cannot always predict which,
/// because in-flight state moves between preflight and apply.
fn explain(e: Error, forced: bool) -> Error {
    let Error::Api {
        status: 409, body, ..
    } = &e
    else {
        return e;
    };
    let hint = if forced {
        "This was already sent with override=true, so it is the topology \
         validator refusing, not the converge gate. Override cannot bypass \
         validation: the change would leave the topology invalid."
    } else {
        "If that names builds in flight, it is the converge gate and \
         override forces past it. If it names the validator (a missing \
         primary, a floor a realizing repo still needs, a live floor edge), \
         override does not help and the refusal has to be resolved first."
    };
    Error::refused(format!("the daemon refused: {body}\n\n{hint}"))
}

/// Cancel every run building into `t`. Reports how far it got: a cancel that
/// fails partway has still cancelled what it cancelled, and reporting that as
/// a flat failure would send the operator to re-cancel runs already gone.
fn cancel_runs(t: &RepoState, api: &dyn MaintApi) -> Result<String, Error> {
    let runs = distinct_runs(&t.in_flight);
    let mut done = 0usize;
    for j in &runs {
        if let Err(e) = api.cancel_run(&j.job_id) {
            return Err(Error::refused(format!(
                "cancelled {done} of {} run(s); {} (run {}) failed: {e}",
                runs.len(),
                j.recipe,
                j.run_id
            )));
        }
        done += 1;
    }
    Ok(format!("cancelled {done} run(s) building into {}", t.name))
}
