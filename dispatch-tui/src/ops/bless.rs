//! The bless ceremony; scratch_buildroot_repo is written after the layout calls, which regenerate dispatch.toml.

use crate::client::{MaintApi, RepoCreate, RepoPatch, RoundOutcome};
use crate::error::Error;
use crate::ops::compare::{self, Round, Wave};
use crate::ops::topology::Topology;
use std::path::{Path, PathBuf};

/// One write the ceremony has left to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Emit the signed attestation for one boundary into the witness.
    /// `restore` is the earlier round, when it has to be put back into the
    /// topology for the daemon to resolve it at all.
    Attest {
        stage1: String,
        stage2: String,
        restore: Option<Box<RepoCreate>>,
    },
    /// Append the tip to `blessed-bases.list`: the permanent-floor marker GC
    /// reads. Cheap, and the one step whose absence is silently destructive.
    Bless { path: PathBuf, tip: String },
    /// Repoint one repo's floor at the new tip, over the layout API.
    Repoint { repo: String, from: String },
    /// `scratch_buildroot_repo` in `dispatch.toml`. Config, not topology.
    ScratchFloor { path: PathBuf, from: String },
    /// The bump-watcher's ABI-drift baseline.
    BumpFloor { path: PathBuf, from: String },
}

impl Step {
    pub fn describe(&self) -> String {
        match self {
            Step::Attest {
                stage1,
                stage2,
                restore,
            } => {
                let note = match restore {
                    Some(_) => format!(
                        " (restoring {stage1} to the topology for the call, then removing it)"
                    ),
                    None => String::new(),
                };
                format!("attest {stage1} -> {stage2}{note}")
            }
            Step::Bless { path, tip } => {
                format!("record {tip} in {}", path.display())
            }
            Step::Repoint { repo, from } => format!("repoint {repo} off {from}"),
            Step::ScratchFloor { path, from } => {
                format!("scratch_buildroot_repo {from} -> the tip, in {}", path.display())
            }
            Step::BumpFloor { path, from } => {
                format!("bump-watcher floor {from} -> the tip, in {}", path.display())
            }
        }
    }

    /// Whether this step goes through the layout API. Config edits have to
    /// follow every one of these; see the module docs.
    fn is_layout(&self) -> bool {
        matches!(self, Step::Attest { .. } | Step::Repoint { .. })
    }
}

/// What blessing this generation still requires.
#[derive(Debug, Clone)]
pub struct Plan {
    pub generation: u32,
    /// The converged tip -- the round the triple-double holds at.
    pub tip: String,
    pub triple: [String; 3],
    /// Targets the triple-double was proved over.
    pub proved_over: usize,
    /// The generation whose tip this one replaces, if any.
    pub outgoing: Option<String>,
    pub steps: Vec<Step>,
}

impl Plan {
    pub fn nothing_to_do(&self) -> bool {
        self.steps.is_empty()
    }

    /// Whether applying this plan leaves the daemon needing a restart.
    /// `scratch_buildroot_repo` is read at startup and nowhere else.
    pub fn needs_restart(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s, Step::ScratchFloor { .. }))
    }
}

/// Build the plan, reading only; refuses a wave whose triple-double does not hold.
pub fn plan(
    layout: &deploy_env::Layout,
    topo: &Topology,
    generation: u32,
    forced_tip: Option<u32>,
) -> Result<Plan, Error> {
    let waves = compare::waves_on_disk(layout, topo);
    let wave = waves
        .iter()
        .find(|w| w.generation == generation)
        .ok_or_else(|| {
            Error::refused(format!(
                "no generation {generation} rounds on this machine, in the topology or on disk"
            ))
        })?;

    let (tip_index, proved_over) = converged_tip(wave, forced_tip)?;
    let triple = [
        wave.rounds[tip_index - 2].clone(),
        wave.rounds[tip_index - 1].clone(),
        wave.rounds[tip_index].clone(),
    ];
    let tip = &triple[2];

    let blessed_path = layout.config_file("blessed-bases.list");
    let blessed = read_blessed(&blessed_path)?;
    // Not simply the last entry: after the Bless step a re-run would find no outgoing tip and drop every repoint.
    let outgoing = blessed.iter().rev().find(|n| *n != &tip.name).cloned();

    let mut steps = Vec::new();

    // Only the final boundary: an attestation lives in its witness, and the earlier round is headed for GC.
    if !attested(&tip.root, &triple[1].name, &tip.name)? {
        let restore = match topo.get(&triple[1].name) {
            Some(_) => None,
            None => Some(Box::new(floor_repo(layout, &triple[1]))),
        };
        steps.push(Step::Attest {
            stage1: triple[1].name.clone(),
            stage2: tip.name.clone(),
            restore,
        });
    }

    // 2. The GC guard.
    if !blessed.iter().any(|n| n == &tip.name) {
        steps.push(Step::Bless {
            path: blessed_path,
            tip: tip.name.clone(),
        });
    }

    // 3. Floors. Only repos floored on the OUTGOING tip: a repo floored on
    //    another repo (Common on Base) inherits the swap and must not be
    //    touched, and the wave's own rounds floor on each other by design.
    let in_wave: Vec<&str> = wave.rounds.iter().map(|r| r.name.as_str()).collect();
    if let Some(out) = &outgoing {
        for repo in &topo.stage_repos {
            if in_wave.contains(&repo.name.as_str()) {
                continue;
            }
            if repo.buildroot_repo.as_deref() == Some(out.as_str()) {
                steps.push(Step::Repoint {
                    repo: repo.name.clone(),
                    from: out.clone(),
                });
            }
        }
    }

    // 4 and 5. Config, after every layout call.
    let dispatch_toml = layout.config_file("dispatch.toml");
    if let Some(cur) = toml_scalar(&dispatch_toml, "scratch_buildroot_repo")? {
        if cur != tip.name {
            steps.push(Step::ScratchFloor {
                path: dispatch_toml,
                from: cur,
            });
        }
    }
    let bump_toml = layout.config_file("bump-watcher.toml");
    if let Some(cur) = toml_scalar(&bump_toml, "floor")? {
        if cur != tip.name {
            steps.push(Step::BumpFloor {
                path: bump_toml,
                from: cur,
            });
        }
    }

    // The daemon regenerates dispatch.toml on every layout call, so a scratch-floor edit before one is lost.
    debug_assert!(
        steps
            .iter()
            .position(|s| matches!(s, Step::ScratchFloor { .. }))
            .map(|at| steps[at..].iter().all(|s| !s.is_layout()))
            .unwrap_or(true),
        "the scratch-floor edit must follow every layout call"
    );

    Ok(Plan {
        generation,
        tip: tip.name.clone(),
        triple: [
            triple[0].name.clone(),
            triple[1].name.clone(),
            triple[2].name.clone(),
        ],
        proved_over,
        outgoing,
        steps,
    })
}

/// The lowest round R >= 3 whose triple-double holds, and its target count; R is an outcome, not a quota.
fn converged_tip(wave: &Wave, forced: Option<u32>) -> Result<(usize, usize), Error> {
    if wave.rounds.len() < 3 {
        return Err(Error::refused(format!(
            "generation {} has {} round(s) on this machine; a triple-double needs three",
            wave.generation,
            wave.rounds.len()
        )));
    }

    let mut arc = Vec::new();
    for i in 2..wave.rounds.len() {
        if let Some(r) = forced {
            if wave.rounds[i].number != r {
                continue;
            }
        }
        let sel = compare::Selection {
            generation: wave.generation,
            rounds: [
                wave.rounds[i - 2].clone(),
                wave.rounds[i - 1].clone(),
                wave.rounds[i].clone(),
            ],
        };
        let triple = compare::run(&sel, &mut |_| {})?;
        if triple.holds() {
            return Ok((i, triple.ab.matched));
        }
        arc.push(format!("  {}", triple.summary()));
    }

    Err(Error::refused(format!(
        "generation {} has not converged, so there is no tip to bless:\n{}",
        wave.generation,
        arc.join("\n")
    )))
}

/// A retired round, described so the daemon will take it back as a pure floor:
/// realizes nothing and is not primary, so convergence has no reason to
/// dispatch into it for the seconds it is present.
fn floor_repo(layout: &deploy_env::Layout, round: &Round) -> RepoCreate {
    RepoCreate {
        name: round.name.clone(),
        root: round.root.clone(),
        trust_root_path: layout
            .catalog()
            .join("trust")
            .join(format!("{}.root.json", round.name)),
        realizes: None,
        primary: false,
        buildroot_repo: round.floor.clone(),
        watch_upstream: false,
        watch_cve: false,
        watch_bump: false,
    }
}

/// Whether the witness already carries a passing attestation for this
/// boundary. `round` mints a fresh id per call, so without this a re-run adds
/// a second record rather than recognising the first.
fn attested(witness_root: &Path, stage1: &str, stage2: &str) -> Result<bool, Error> {
    let dir = witness_root.join("attestations");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(false);
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "toml") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(v) = text.parse::<toml::Value>() else {
            continue;
        };
        let get = |table: &str, key: &str| -> Option<String> {
            v.get(table)?.get(key)?.as_str().map(str::to_string)
        };
        let passed = v
            .get("attestation")
            .and_then(|a| a.get("recipes_fail"))
            .and_then(toml::Value::as_integer)
            == Some(0);
        if get("verifier", "stage1_repo").as_deref() == Some(stage1)
            && get("verifier", "stage2_repo").as_deref() == Some(stage2)
            && passed
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn read_blessed(path: &Path) -> Result<Vec<String>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io(path, e)),
    };
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect())
}

/// One top-level `key = "value"` out of a TOML config, without parsing the
/// whole file into a schema this crate does not own.
fn toml_scalar(path: &Path, key: &str) -> Result<Option<String>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(path, e)),
    };
    Ok(scalar_line(&text, key).map(|(_, v)| v))
}

/// `(line index, value)` of a top-level `key = "value"`, line-based so operator comments survive.
fn scalar_line(text: &str, key: &str) -> Option<(usize, String)> {
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if !t.starts_with(key) {
            continue;
        }
        let rest = t[key.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        if let Some(v) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
            return Some((i, v.to_string()));
        }
    }
    None
}

/// Replace that line's value, leaving the rest of the line -- its alignment
/// and its trailing comment -- alone.
fn set_scalar(text: &str, key: &str, value: &str) -> Option<String> {
    let (idx, old) = scalar_line(text, key)?;
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[idx] = lines[idx].replacen(&format!("\"{old}\""), &format!("\"{value}\""), 1);
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

/// Atomic replace keeping mode and owner: the daemon reads these as another user.
fn replace_file(path: &Path, content: &str) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let (mode, uid, gid) = match std::fs::metadata(path) {
        Ok(m) => (m.mode() & 0o7777, m.uid(), m.gid()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let dir = path.parent().unwrap_or(Path::new("."));
            let d = std::fs::metadata(dir).map_err(|e| Error::io(dir, e))?;
            (0o644, d.uid(), d.gid())
        }
        Err(e) => return Err(Error::io(path, e)),
    };
    let tmp = path.with_extension("tmp-bless");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::io(&tmp, e)),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| Error::io(&tmp, e))?;
    let written = (|| {
        // Best effort: a process that cannot chown is not root, and the file
        // already carries its own ownership.
        let _ = std::os::unix::fs::fchown(&f, Some(uid), Some(gid));
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::io(&tmp, e));
    }
    std::fs::rename(&tmp, path).map_err(|e| Error::io(path, e))
}

/// What one applied step did, for the operator's record.
#[derive(Debug, Clone)]
pub struct Done {
    pub step: Step,
    pub detail: String,
}

/// Apply in order, stopping at the first failure; the plan is resumable.
pub fn apply(
    api: &dyn MaintApi,
    plan: &Plan,
    on: &mut dyn FnMut(&str),
) -> Result<Vec<Done>, Error> {
    let mut done = Vec::new();
    for step in &plan.steps {
        on(&step.describe());
        let detail = match step {
            Step::Attest {
                stage1,
                stage2,
                restore,
            } => {
                if let Some(create) = restore {
                    api.create_repo(create)?;
                }
                let outcome = api.round("buildroot", stage1, stage2);
                // Undone either way: a retired round left in the topology is a live floor nobody asked for.
                if restore.is_some() {
                    if let Err(e) = api.delete_repo(stage1, false) {
                        on(&format!("warning: could not remove {stage1} again: {e}"));
                    }
                }
                match outcome? {
                    RoundOutcome::FixedPoint {
                        total,
                        attestation,
                    } => format!(
                        "fixed-point PASSED over {total} targets; {}",
                        attestation.display()
                    ),
                    other => {
                        return Err(Error::refused(format!(
                            "{stage1} -> {stage2}: {}; nothing further was applied",
                            other.summary()
                        )));
                    }
                }
            }
            Step::Bless { path, tip } => {
                let mut text = match std::fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(e) => return Err(Error::io(path, e)),
                };
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(tip);
                text.push('\n');
                replace_file(path, &text)?;
                format!("{tip} recorded as a permanent floor")
            }
            Step::Repoint { repo, from } => {
                let patch = RepoPatch {
                    buildroot_repo: Some(Some(plan.tip.clone())),
                    ..Default::default()
                };
                api.patch_repo(repo, &patch, false)?;
                format!("{repo}: {from} -> {}", plan.tip)
            }
            Step::ScratchFloor { path, from } => {
                let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
                let next = set_scalar(&text, "scratch_buildroot_repo", &plan.tip)
                    .ok_or_else(|| Error::refused(format!(
                        "{}: no scratch_buildroot_repo line to rewrite",
                        path.display()
                    )))?;
                replace_file(path, &next)?;
                format!("scratch_buildroot_repo: {from} -> {}", plan.tip)
            }
            Step::BumpFloor { path, from } => {
                let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
                let next = set_scalar(&text, "floor", &plan.tip).ok_or_else(|| {
                    Error::refused(format!("{}: no floor line to rewrite", path.display()))
                })?;
                replace_file(path, &next)?;
                format!("bump-watcher floor: {from} -> {}", plan.tip)
            }
        };
        on(&format!("  {detail}"));
        done.push(Done {
            step: step.clone(),
            detail,
        });
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_api_steps_are_layout_calls() {
        let p = PathBuf::from("/x");
        let s = |s: &str| s.to_string();
        let attest = Step::Attest { stage1: s("a"), stage2: s("b"), restore: None };
        assert!(attest.is_layout());
        assert!(Step::Repoint { repo: s("r"), from: s("a") }.is_layout());
        assert!(!Step::Bless { path: p.clone(), tip: s("b") }.is_layout());
        assert!(!Step::ScratchFloor { path: p.clone(), from: s("a") }.is_layout());
        assert!(!Step::BumpFloor { path: p, from: s("a") }.is_layout());
    }

    #[test]
    fn a_target_that_cannot_be_statted_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("loop.toml");
        std::os::unix::fs::symlink(&path, &path).unwrap();
        replace_file(&path, "x\n").unwrap_err();
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
    }
}
