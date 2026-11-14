//! The retention timer: a standing payload-eviction policy, one pass per
//! interval over each `[[retention.repo]]`. docs/components/dispatcher.md,
//! "Repo retention".

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use repo_server::{Repo, RetentionLog, RetentionPass, RetentionPolicy, RetentionTimer};

use crate::config::{Config, RetentionConfig, RetentionRepoConfig};
use crate::state::{AuditEntry, StateStore};

/// How often the loop checks whether a pass is due.
pub const WAKE: Duration = Duration::from_secs(600);

pub fn log_path(state_dir: &Path) -> PathBuf {
    state_dir.join("retention.json")
}

pub fn timer(cfg: &RetentionConfig) -> RetentionTimer {
    RetentionTimer {
        enabled: cfg.enabled,
        dry_run: cfg.dry_run,
        interval_secs: cfg.interval_secs,
        policies: cfg.repos.iter().map(|r| (r.name.clone(), r.describe())).collect(),
    }
}

/// Due when the newest pass is at least `interval` old, or there is none. A
/// pass time that will not parse is due, so a damaged log never stalls it.
pub fn due(log: &RetentionLog, interval: Duration, now: SystemTime) -> bool {
    let Some(last) = log.passes.last() else { return true };
    match pkg_tuf::parse_expires(&last.at) {
        Ok(at) => now.duration_since(at).is_ok_and(|age| age >= interval),
        Err(_) => true,
    }
}

/// One pass over every configured repo, in order. A refusal or error is
/// recorded on its repo's entry and the pass goes on.
pub fn run_pass(cfg: &Config, now: SystemTime) -> Vec<RetentionPass> {
    cfg.retention.repos.iter().map(|r| pass_repo(cfg, r, now)).collect()
}

fn pass_repo(cfg: &Config, r: &RetentionRepoConfig, now: SystemTime) -> RetentionPass {
    let mut pass = RetentionPass {
        repo: r.name.clone(),
        at: pkg_tuf::format_expires(now),
        dry_run: cfg.retention.dry_run,
        policy: r.describe(),
        ..Default::default()
    };
    if let Err(why) = try_pass(cfg, r, now, &mut pass) {
        pass.error = Some(why);
    }
    pass
}

fn try_pass(cfg: &Config, r: &RetentionRepoConfig, now: SystemTime, pass: &mut RetentionPass) -> Result<(), String> {
    let s = |e: repo_server::Error| e.to_string();
    let Some(t) = cfg.stage_repos.iter().find(|t| t.name == r.name) else {
        return Err("not in the topology".to_string());
    };
    if t.url.is_some() {
        return Err("a federated mirror: evict at its source".to_string());
    }
    if blessed(cfg.retention.blessed_list.as_deref())?.contains(&r.name) {
        return Err("in blessed-bases.list: a permanent floor, never evicted from".to_string());
    }
    if !t.root.join("metadata/1.root.json").exists() {
        return Err("not published yet".to_string());
    }
    let dry_run = cfg.retention.dry_run;
    let signer = if dry_run {
        None
    } else {
        let seed = t.signing_key_seed_hex.as_deref().ok_or("no gated seed to sign the eviction with")?;
        Some(crate::publisher_fs::signer_from_seed_hex(seed).map_err(|e| e.to_string())?)
    };
    let repo = Repo::open(&t.root).map_err(s)?.with_freshness(cfg.trust.freshness());

    let min_age = Duration::from_secs(cfg.retention.gc_min_age_secs);
    if dry_run {
        let stores = repo.gc_plan(min_age).map_err(s)?;
        pass.gc_blobs = stores.iter().map(|st| st.reap).sum();
        pass.gc_bytes = stores.iter().map(|st| st.reap_bytes).sum();
    } else {
        let stats = repo.gc(min_age).map_err(s)?;
        pass.gc_blobs = stats.deleted;
        pass.gc_bytes = stats.bytes_freed;
    }

    let keys = r
        .signed_before_root
        .map(|n| repo_server::retired_targets_keys(&t.root.join("metadata"), n))
        .transpose()
        .map_err(s)?;
    let (budget_bytes, budget_builds) = repo_server::parse_budget(&r.budget).map_err(s)?.split();
    let policy = RetentionPolicy {
        signed_by: keys,
        // An age past what SystemTime can hold ages nothing out, rather than
        // panicking the pass for every repo.
        published_before: r.older_than_days.map(|d| {
            now.checked_sub(Duration::from_secs(d.saturating_mul(86_400))).unwrap_or(SystemTime::UNIX_EPOCH)
        }),
        without_provenance: r.no_provenance,
        buildroot_below: r.buildroot_below,
        keep: r.keep,
        budget_bytes,
        budget_builds,
    };
    let others: Vec<&Path> = cfg
        .stage_repos
        .iter()
        .filter(|o| o.name != r.name && o.url.is_none())
        .map(|o| o.root.as_path())
        .collect();
    let guard = || repo_server::protected_inputs(&r.name, &others).map_err(s);
    let protected = guard()?;
    let mut plan = repo.retention_plan(&policy, &protected).map_err(s)?;
    // Another repo may have published onto a planned build during the walk.
    let fresh = guard()?;
    if fresh != protected {
        plan = repo.retention_plan(&policy, &fresh).map_err(s)?;
    }
    pass.builds = plan.builds.len();
    pass.frees_bytes = plan.frees_bytes;
    pass.over_budget = plan.over_budget;
    pass.already_evicted = plan.already_evicted;
    if let Some(signer) = signer.filter(|_| !plan.builds.is_empty()) {
        let builds: Vec<repo_server::BuildId> = plan.builds.iter().map(|b| b.build.clone()).collect();
        pass.evicted_keys = repo.evict(&signer, &builds).map_err(s)?.evicted_keys.len();
    }
    Ok(())
}

fn blessed(path: Option<&Path>) -> Result<Vec<String>, String> {
    let Some(path) = path else { return Ok(Vec::new()) };
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}; cannot tell whether the repo is blessed", path.display())),
    }
}

/// One line per repo for the journal, and an audit row per eviction.
pub fn report(passes: &[RetentionPass], store: &dyn StateStore) {
    for p in passes {
        let mode = if p.dry_run { " (dry run)" } else { "" };
        match &p.error {
            Some(why) => eprintln!("retention: {}{mode} skipped: {why}", p.repo),
            None => eprintln!(
                "retention: {}{mode}: gc {} {} blob(s), {}; {} {} build(s) ({} key(s)), the next gc frees {}{}",
                p.repo,
                if p.dry_run { "would reap" } else { "reaped" },
                p.gc_blobs,
                crate::gc::fmt_bytes(p.gc_bytes),
                if p.dry_run { "would evict" } else { "evicted" },
                p.builds,
                p.evicted_keys,
                crate::gc::fmt_bytes(p.frees_bytes),
                if p.over_budget > 0 { format!("; {} more wait for a later pass", p.over_budget) } else { String::new() },
            ),
        }
        if p.dry_run || p.evicted_keys == 0 {
            continue;
        }
        let entry = AuditEntry {
            ts: p.at.clone(),
            subject: "daemon".to_string(),
            action: "retention-evict".to_string(),
            target: format!("{}: {} build(s), {} key(s)", p.repo, p.builds, p.evicted_keys),
            token_claims_hash: String::new(),
        };
        if let Err(e) = store.audit_append(&entry) {
            eprintln!("retention: audit append failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass_at(at: &str) -> RetentionPass {
        RetentionPass { at: at.into(), ..Default::default() }
    }

    #[test]
    fn a_pass_is_due_once_the_newest_is_an_interval_old() {
        let now = pkg_tuf::parse_expires("2026-11-07T12:00:00Z").unwrap();
        let day = Duration::from_secs(86_400);
        assert!(due(&RetentionLog::default(), day, now));
        let log = |at: &str| RetentionLog { passes: vec![pass_at("2026-01-01T00:00:00Z"), pass_at(at)], ..Default::default() };
        assert!(!due(&log("2026-11-07T00:00:00Z"), day, now));
        assert!(due(&log("2026-11-06T12:00:00Z"), day, now));
        assert!(!due(&log("2026-11-08T00:00:00Z"), day, now), "a pass from the future is not overdue");
        assert!(due(&log("garbage"), day, now));
    }

    #[test]
    fn the_blessed_list_skips_comments_and_blanks() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("blessed-bases.list");
        assert!(blessed(Some(&p)).unwrap().is_empty());
        assert!(blessed(None).unwrap().is_empty());
        std::fs::write(&p, "# floors\n\n Buildroot-8.5 \n").unwrap();
        assert_eq!(blessed(Some(&p)).unwrap(), vec!["Buildroot-8.5".to_string()]);
        assert!(blessed(Some(dir.path())).is_err());
    }
}
