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
    // Zero scored mutants never passes: "pass by zero" is the wrong
    // default. Integer compare because caught/scored*100 in f64 lands
    // just under an exact target (29/100 -> 28.999...).
    let scored = u64::from(counts.scored());
    let passed = scored > 0
        && u64::from(counts.caught) * 100 >= u64::from(target.kill_rate_target) * scored;
    Ok(CrateVerdict {
        id: id.to_string(),
        target: target.kill_rate_target,
        counts,
        kill_rate,
        passed,
    })
}

/// Verify every crate in `schedule` against `<outcomes_dir>/<crate-id>.json`.
pub fn verify_all(schedule: &Schedule, outcomes_dir: &Path) -> Result<Verdict, Error> {
    let mut crates = Vec::with_capacity(schedule.crates.len());
    for target in &schedule.crates {
        let path = outcomes_dir.join(format!("{}.json", target.id));
        // Only an absent file is a soft FAIL reported alongside the
        // others (a crashed run for one crate); any other stat error,
        // a malformed file, or a file that lacks the crate's package
        // (wrong package name) is a hard error.
        let verdict = match std::fs::metadata(&path) {
            Ok(_) => {
                let outcomes = parse_outcomes(&path)?;
                verify_crate(&target.id, &outcomes, schedule)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CrateVerdict {
                id: target.id.clone(),
                target: target.kill_rate_target,
                counts: Counts::default(),
                kill_rate: None,
                passed: false,
            },
            Err(source) => return Err(Error::Io { path, source }),
        };
        crates.push(verdict);
    }
    let passed = !crates.is_empty() && crates.iter().all(|c| c.passed);
    Ok(Verdict { crates, passed })
}
