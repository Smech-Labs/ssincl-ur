use std::path::Path;

use crate::config::Schedule;
use crate::error::Error;
use crate::outcomes::{Counts, Outcomes, parse_outcomes};

/// Verdict for one crate.
#[derive(Debug, Clone)]
pub struct CrateVerdict {
    pub id: String,
    pub target: u32,
    pub counts: Counts,
    /// `None` when there were no scored mutants (Counts::kill_rate -> None).
    pub kill_rate: Option<f64>,
    pub passed: bool,
}

/// Verdict across every crate in a schedule.
#[derive(Debug)]
pub struct Verdict {
    pub crates: Vec<CrateVerdict>,
    pub passed: bool,
}

pub fn verify_crate(id: &str, outcomes: &Outcomes, schedule: &Schedule) -> Result<CrateVerdict, Error> {
    let target = schedule
        .find(id)
        .ok_or_else(|| Error::UnknownCrate {
            name: id.to_string(),
        })?;
    let counts = outcomes
        .get(id)
        .copied()
        .ok_or_else(|| Error::NoMutants {
            name: id.to_string(),
        })?;
    let kill_rate = counts.kill_rate();
    // A run with no scored mutants does not clear the gate -- it
    // signals the test harness produced nothing comparable, which is
    // either a broken cargo-mutants invocation or a crate where every
    // mutant was Unviable. Either way, the operator needs to look at
    // it; "pass by zero" is the wrong default.
    let passed = match kill_rate {
        Some(rate) => rate >= target.kill_rate_target as f64,
        None => false,
    };
    Ok(CrateVerdict {
        id: id.to_string(),
        target: target.kill_rate_target,
        counts,
        kill_rate,
        passed,
    })
}

/// Verify every crate in `schedule`. For each, read
/// `<outcomes_dir>/<crate-id>.json`. If a per-crate file is missing
/// the crate is reported as failed with `NoMutants`-equivalent
/// semantics (counts zeroed); the caller's exit code therefore
/// reflects "every gated crate must have outcomes."
pub fn verify_all(schedule: &Schedule, outcomes_dir: &Path) -> Result<Verdict, Error> {
    let mut crates = Vec::with_capacity(schedule.crates.len());
    for target in &schedule.crates {
        let path = outcomes_dir.join(format!("{}.json", target.id));
        // A missing per-crate file is a gate FAILURE (cargo-mutants
        // produced no results for a gated crate), not a hard error:
        // it must yield a failed verdict (exit 1) so it is reported
        // alongside the other crates, distinct from a malformed file
        // which stays a ParseOutcomes hard error (exit 3).
        let verdict = if path.exists() {
            let outcomes = parse_outcomes(&path)?;
            verify_crate(&target.id, &outcomes, schedule)?
        } else {
            CrateVerdict {
                id: target.id.clone(),
                target: target.kill_rate_target,
                counts: Counts::default(),
                kill_rate: None,
                passed: false,
            }
        };
        crates.push(verdict);
    }
    let passed = crates.iter().all(|c| c.passed);
    Ok(Verdict { crates, passed })
}
