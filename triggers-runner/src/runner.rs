//! Runner: turns a list of affected `TriggerRule`s into `TriggerResult`s.
//!
//! Each rule is dispatched in its own sandbox via `pkg_sandbox`. There is
//! no shared state between triggers and no implicit ordering beyond the
//! input order -- if `affected_rules` produced them in that order, we
//! preserve it.
//!
//! Path translation: every absolute path that comes out of the rule
//! (`command.program`, each `sandbox.read_paths` entry, each
//! `sandbox.write_paths` entry) is joined beneath `root`. In Online
//! mode `root = "/"` and the join is a no-op; in Prebake mode it
//! re-roots the rule onto a staging tree.
//!
//! Sandbox FS rules: `read_paths` map to `FsAccess::RO`, `write_paths` to
//! `FsAccess::RW`. A baseline of `/usr` RX and `/etc/ld.so.cache` RO
//! (translated under `root`) is added so dynamically-linked trigger
//! binaries can actually exec; without this every trigger would be
//! denied at landlock load. If a rule explicitly lists one of these
//! baseline paths in its write set, the access mode is upgraded rather
//! than duplicated -- `pkg_sandbox::SandboxSpec::validate` rejects
//! duplicate `fs_allow` paths.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pkg_sandbox::{
    Command as SbCommand, FsAccess, FsRule, NetMode, Output as SbOutput,
    SandboxSpec as SbSpec, SyscallProfile, spawn_command,
};
use triggers_core::TriggerRule;

use crate::uid::current_user_to_root;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Online,
    Prebake,
}

#[derive(Debug, Clone)]
pub struct Runner {
    pub mode: RunMode,
    pub root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecStatus {
    Success,
    NonZero(i32),
    Signaled(i32),
    TimedOut,
    Error(String),
}

impl ExecStatus {
    pub fn is_success(&self) -> bool {
        matches!(self, ExecStatus::Success)
    }
}

#[derive(Debug, Clone)]
pub struct TriggerResult {
    pub rule_name: String,
    pub status: ExecStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
}

pub fn open(mode: RunMode, root: &Path) -> Runner {
    Runner {
        mode,
        root: root.to_path_buf(),
    }
}

impl Runner {
    pub fn run(&mut self, affected: &[&TriggerRule]) -> Vec<TriggerResult> {
        affected.iter().map(|r| self.run_one(r)).collect()
    }

    fn run_one(&self, rule: &TriggerRule) -> TriggerResult {
        let start = Instant::now();
        let spec = self.build_spec(rule);
        let cmd = self.build_command(rule);
        let (status, stdout, stderr) = match spawn_command(spec, cmd) {
            Ok(o) => {
                let SbOutput { status, stdout, stderr } = o;
                (classify(status), stdout, stderr)
            }
            Err(e) => (ExecStatus::Error(e.to_string()), Vec::new(), Vec::new()),
        };
        TriggerResult {
            rule_name: rule.name.clone(),
            status,
            stdout,
            stderr,
            duration: start.elapsed(),
        }
    }

    fn build_spec(&self, rule: &TriggerRule) -> SbSpec {
        let mut fs: Vec<FsRule> = Vec::new();
        push_or_upgrade(&mut fs, self.translate("/usr"), FsAccess::RX);
        push_or_upgrade(
            &mut fs,
            self.translate("/etc/ld.so.cache"),
            FsAccess::RO,
        );
        for p in &rule.sandbox.read_paths {
            push_or_upgrade(&mut fs, self.translate(p), FsAccess::RO);
        }
        for p in &rule.sandbox.write_paths {
            push_or_upgrade(&mut fs, self.translate(p), FsAccess::RW);
        }

        SbSpec {
            fs_allow: fs,
            syscall_allow: SyscallProfile::Minimal,
            net: NetMode::None,
            uid_map: current_user_to_root(),
            working_dir: self.root.clone(),
            env: Vec::new(),
            timeout: rule.timeout,
        }
    }

    fn build_command(&self, rule: &TriggerRule) -> SbCommand {
        SbCommand {
            program: self.translate(&rule.command.program),
            args: rule.command.args.clone(),
        }
    }

    pub(crate) fn translate(&self, p: &str) -> PathBuf {
        let stripped = p.strip_prefix('/').unwrap_or(p);
        if stripped.is_empty() {
            return self.root.clone();
        }
        self.root.join(stripped)
    }
}

fn push_or_upgrade(fs: &mut Vec<FsRule>, path: PathBuf, access: FsAccess) {
    if let Some(existing) = fs.iter_mut().find(|r| r.path == path) {
        existing.access = merge_access(existing.access, access);
    } else {
        fs.push(FsRule::new(path, access));
    }
}

fn merge_access(a: FsAccess, b: FsAccess) -> FsAccess {
    FsAccess {
        read: a.read || b.read,
        write: a.write || b.write,
        execute: a.execute || b.execute,
    }
}

fn classify(s: pkg_sandbox::ExitStatus) -> ExecStatus {
    if s.timed_out {
        return ExecStatus::TimedOut;
    }
    if let Some(sig) = s.signal {
        return ExecStatus::Signaled(sig);
    }
    match s.code {
        Some(0) => ExecStatus::Success,
        Some(c) => ExecStatus::NonZero(c),
        None => ExecStatus::Error("process exited with no code or signal".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translate_online_is_identity() {
        let r = open(RunMode::Online, Path::new("/"));
        assert_eq!(r.translate("/usr/bin/ldconfig"), PathBuf::from("/usr/bin/ldconfig"));
        assert_eq!(r.translate("/"), PathBuf::from("/"));
    }

    #[test]
    fn translate_prebake_reroots_under_staging() {
        let r = open(RunMode::Prebake, Path::new("/staging/x"));
        assert_eq!(
            r.translate("/usr/bin/ldconfig"),
            PathBuf::from("/staging/x/usr/bin/ldconfig")
        );
        assert_eq!(r.translate("/"), PathBuf::from("/staging/x"));
    }

    #[test]
    fn merge_access_is_union() {
        let m = merge_access(FsAccess::RO, FsAccess::RW);
        assert!(m.read && m.write && !m.execute);
        let m = merge_access(FsAccess::RX, FsAccess::RW);
        assert!(m.read && m.write && m.execute);
    }

    #[test]
    fn push_or_upgrade_dedupes_and_unions() {
        let mut fs = Vec::new();
        push_or_upgrade(&mut fs, PathBuf::from("/usr"), FsAccess::RX);
        push_or_upgrade(&mut fs, PathBuf::from("/usr"), FsAccess::RW);
        assert_eq!(fs.len(), 1);
        assert!(fs[0].access.read && fs[0].access.write && fs[0].access.execute);
    }

    #[test]
    fn classify_maps_exit_codes() {
        assert_eq!(
            classify(pkg_sandbox::ExitStatus { code: Some(0), signal: None, timed_out: false }),
            ExecStatus::Success
        );
        assert_eq!(
            classify(pkg_sandbox::ExitStatus { code: Some(2), signal: None, timed_out: false }),
            ExecStatus::NonZero(2)
        );
        assert_eq!(
            classify(pkg_sandbox::ExitStatus { code: None, signal: Some(15), timed_out: false }),
            ExecStatus::Signaled(15)
        );
        assert_eq!(
            classify(pkg_sandbox::ExitStatus { code: None, signal: Some(9), timed_out: true }),
            ExecStatus::TimedOut
        );
        match classify(pkg_sandbox::ExitStatus { code: None, signal: None, timed_out: false }) {
            ExecStatus::Error(_) => {}
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn exec_status_is_success_predicate() {
        assert!(ExecStatus::Success.is_success());
        assert!(!ExecStatus::NonZero(1).is_success());
        assert!(!ExecStatus::TimedOut.is_success());
    }

    #[test]
    fn build_spec_threads_read_and_write_paths_through_translate() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "fanout".to_string(),
            watch: vec![PathPattern::new("/never/**")],
            command: Command::new("/usr/bin/true", vec![]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec {
                read_paths: vec!["/usr/share/icons".into()],
                write_paths: vec!["/var/cache/icons".into(), "/usr".into()],
            },
        };

        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let spec = runner.build_spec(&rule);

        let by_path = |p: &str| {
            spec.fs_allow
                .iter()
                .find(|r| r.path == PathBuf::from(p))
                .unwrap_or_else(|| panic!("missing fs rule for {p}"))
                .access
        };

        assert_eq!(by_path("/stage/usr/share/icons"), FsAccess::RO);
        assert_eq!(by_path("/stage/var/cache/icons"), FsAccess::RW);

        let usr_access = by_path("/stage/usr");
        assert!(usr_access.read);
        assert!(usr_access.write);
        assert!(usr_access.execute);
    }

    #[test]
    fn open_records_mode_and_root() {
        let r = open(RunMode::Online, Path::new("/"));
        assert_eq!(r.mode, RunMode::Online);
        assert_eq!(r.root, PathBuf::from("/"));
        let r = open(RunMode::Prebake, Path::new("/var/tmp/stage"));
        assert_eq!(r.mode, RunMode::Prebake);
        assert_eq!(r.root, PathBuf::from("/var/tmp/stage"));
    }
}
