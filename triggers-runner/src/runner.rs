//! Runner: turns a list of affected `TriggerRule`s into `TriggerResult`s.
//!
//! There is no shared state between triggers and no implicit ordering
//! beyond the input order -- if `affected_rules` produced them in that
//! order, we preserve it.
//!
//! Confinement is per-mode, not universal (see the Sandbox section of
//! `docs/design/triggers.md`). Prebake dispatches each rule in its own
//! `pkg_sandbox` sandbox; Online runs it directly via `crate::direct`,
//! because on a live system the caller is already root, the trigger
//! binary arrived in the same verified transaction, and the two
//! `systemctl` rules cannot reach the service manager from inside a
//! user + PID namespace at all. `confined()` is the single decision
//! point, and it is keyed on the root as well as the mode: an Online
//! runner pointed anywhere but `/` is operating on a staged tree and
//! stays sandboxed.
//!
//! Path translation: every absolute path that comes out of the rule
//! (`command.program`, each `sandbox.read_paths` entry, each
//! `sandbox.write_paths` entry, plus any `ExtraArg::Path` from the
//! parameter resolver) is joined beneath `root`. In Online mode
//! `root = "/"` and the join is a no-op; in Prebake mode it re-roots
//! the rule onto a staging tree. The re-root is a confinement boundary:
//! a path that would escape `root` (absolute escape or `..` component)
//! is rejected as `ExecError::PathEscape` (see `translate`).
//!
//! Sandbox FS rules (Prebake only): `read_paths` map to `FsAccess::RO`,
//! `write_paths` to `FsAccess::RW` on the *containing directory*. A
//! baseline of `/usr` RX and `/etc/ld.so.cache` RO (translated under
//! `root`) is added so dynamically-linked trigger binaries can actually
//! exec; without this every trigger would be denied at landlock load. If
//! a rule explicitly lists one of these baseline paths in its write set,
//! the access mode is upgraded rather than duplicated --
//! `pkg_sandbox::SandboxSpec::validate` rejects duplicate `fs_allow`
//! paths.
//!
//! Two properties of landlock drive how `write_paths` are mapped, both
//! learned the hard way (every rule in the default ruleset failed before
//! this):
//!
//! - The child opens every `fs_allow` path with `O_PATH` before exec, so
//!   a path that does not exist yet is not "no grant", it is a fatal
//!   ENOENT that surfaces as a spawn failure. Trigger rules name their
//!   *outputs*, which by definition may not exist -- `/etc/ld.so.cache~`
//!   never does outside an ldconfig run.
//! - A rule on a regular file is masked down to file-level rights, which
//!   do not include `MAKE_REG`/`REMOVE_FILE`/`REFER`. Nearly every cache
//!   regenerator writes a temp file next to its target and renames, so a
//!   grant on the target file alone denies the tool's actual write path.
//!
//! Both are answered by granting the containing directory (landlock
//! `path_beneath` is recursive, so newly created entries beneath it are
//! covered) and creating it when absent. Read paths take the opposite
//! treatment: an absent one is simply dropped, since there is nothing
//! there to read and materializing it would be inventing state.
//!
//! Parameter substitution: four rules in the default ruleset
//! (`gtk-update-icon-cache`, `semodule`, `install-info`,
//! `systemctl-preset`) need an argument derived from the matched paths.
//! `run_with_changes` consults `crate::resolver` to compute per-rule
//! invocations; each
//! parameterized fire produces its own `TriggerResult` with the
//! disambiguating path appended to `rule_name` (e.g.
//! `gtk-update-icon-cache(/usr/share/icons/hicolor)`). `run` is a
//! shorthand for `run_with_changes(_, &[])`: parameterized rules
//! receive no matched paths and therefore fire zero times.

use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use pkg_sandbox::{
    Command as SbCommand, FsAccess, FsRule, NetMode, Output as SbOutput,
    SandboxSpec as SbSpec, SyscallProfile, spawn_command,
};
use triggers_core::TriggerRule;

use crate::direct;
use crate::resolver::{self, ExtraArg, ParamInvocation};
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
    /// The rule does not apply to this system, so nothing ran. Today the
    /// only cause is a command that is not installed: the ruleset is
    /// fixed and system-wide, but a minimal image carries no `dconf` or
    /// `texhash`. The wrapped string is a short human reason for logs.
    /// Distinct from every other variant in that it is not a failure --
    /// consumers should count `is_failure`, not `!is_success`.
    Skipped(String),
    Error(ExecError),
}

impl ExecStatus {
    pub fn is_success(&self) -> bool {
        matches!(self, ExecStatus::Success)
    }

    /// A trigger that ran and did not succeed. `Skipped` is neither: a
    /// rule naming a tool this system does not have is not a fault the
    /// operator can act on, and reporting it as one buries the failures
    /// that matter.
    pub fn is_failure(&self) -> bool {
        !matches!(self, ExecStatus::Success | ExecStatus::Skipped(_))
    }
}

/// Why a trigger fire produced no exit verdict. Two cases:
/// `Spawn` is the sandbox launcher failing before or while running the
/// child (spec validation, userns/landlock setup, exec, wait); the
/// wrapped string is `pkg_sandbox::Error`'s `Display` output, retained
/// for diagnostic logging only -- consumers should match on the variant
/// rather than parse the message. `NoExitInfo` is the unusual case
/// where `waitpid` returns a child status with neither an exit code nor
/// a signal; not reachable on Linux in practice, kept for completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    Spawn(String),
    NoExitInfo,
    /// A rule or derived `ExtraArg::Path` contained a path that does not
    /// confine under `root` after re-rooting (an absolute escape or a
    /// `..` component). The re-root onto `root` is the Prebake security
    /// boundary, so such a rule fires zero times rather than reaching
    /// above the staging tree. The wrapped string is the offending raw
    /// path, for diagnostic logging only.
    PathEscape(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Spawn(s) => write!(f, "sandbox spawn failed: {s}"),
            ExecError::NoExitInfo => f.write_str("process exited with no code or signal"),
            ExecError::PathEscape(p) => {
                write!(f, "path escapes the re-root boundary: {p}")
            }
        }
    }
}

impl std::error::Error for ExecError {}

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
    /// Dispatch each affected rule with its static command. Parameterized
    /// rules (gtk-update-icon-cache, semodule, install-info,
    /// systemctl-preset) need per-match arguments that this shorthand does
    /// not provide -- they fire zero times. For full coverage of the default ruleset, callers
    /// should use `run_with_changes` and pass the original changed paths.
    pub fn run(&mut self, affected: &[&TriggerRule]) -> Vec<TriggerResult> {
        self.run_with_changes(affected, &[])
    }

    /// Dispatch each affected rule. Parameterized rules expand into one
    /// invocation per derived argument set; their `TriggerResult`s carry
    /// a disambiguating suffix on `rule_name`.
    pub fn run_with_changes(
        &mut self,
        affected: &[&TriggerRule],
        changed: &[PathBuf],
    ) -> Vec<TriggerResult> {
        let mut out: Vec<TriggerResult> = Vec::with_capacity(affected.len());
        for rule in affected {
            let matched: Vec<&Path> = changed
                .iter()
                .filter(|p| rule.matches_path(p))
                .map(|p| p.as_path())
                .collect();
            match resolver::derive(&rule.name, &matched) {
                Some(invocations) => {
                    for inv in &invocations {
                        out.push(self.dispatch(rule, inv));
                    }
                }
                None => {
                    out.push(self.dispatch(rule, &ParamInvocation { extra_args: vec![] }));
                }
            }
        }
        out
    }

    /// Whether this run gets a sandbox. Prebake always does. Online does
    /// only when it is not actually online: `root` is the whole test --
    /// a runner pointed at an alternate root (`pkg --root`, a test
    /// tmpdir) is operating on a staged tree whatever its mode label
    /// says, and running unconfined tools against one would let them
    /// write through to the host's `/etc`.
    fn confined(&self) -> bool {
        self.mode == RunMode::Prebake || self.root != Path::new("/")
    }

    fn dispatch(&self, rule: &TriggerRule, inv: &ParamInvocation) -> TriggerResult {
        let start = Instant::now();
        let name = result_name(&rule.name, inv);
        let cmd = match self.build_command(rule, inv) {
            Ok(cmd) => cmd,
            Err(e) => return escape_result(name, e, start),
        };
        if !cmd.program.exists() {
            return result(
                name,
                ExecStatus::Skipped(format!("command not installed: {}", cmd.program.display())),
                start,
            );
        }
        let (status, stdout, stderr) = if self.confined() {
            let spec = match self.build_spec(rule) {
                Ok(spec) => spec,
                Err(e) => return escape_result(name, e, start),
            };
            match spawn_command(spec, cmd) {
                Ok(o) => {
                    let SbOutput { status, stdout, stderr } = o;
                    (classify(status), stdout, stderr)
                }
                Err(e) => (
                    ExecStatus::Error(ExecError::Spawn(e.to_string())),
                    Vec::new(),
                    Vec::new(),
                ),
            }
        } else {
            match direct::run(&cmd.program, &cmd.args, &self.root, rule.timeout) {
                Ok((status, stdout, stderr)) => (classify(status), stdout, stderr),
                Err(e) => (
                    ExecStatus::Error(ExecError::Spawn(e.to_string())),
                    Vec::new(),
                    Vec::new(),
                ),
            }
        };
        TriggerResult {
            rule_name: name,
            status,
            stdout,
            stderr,
            duration: start.elapsed(),
        }
    }

    fn build_spec(&self, rule: &TriggerRule) -> Result<SbSpec, ExecError> {
        let mut fs: Vec<FsRule> = Vec::new();
        self.push_read(&mut fs, "/usr", FsAccess::RX)?;
        self.push_read(&mut fs, "/etc/ld.so.cache", FsAccess::RO)?;
        for p in &rule.sandbox.read_paths {
            self.push_read(&mut fs, p, FsAccess::RO)?;
        }
        for p in &rule.sandbox.write_paths {
            self.push_write(&mut fs, p)?;
        }

        Ok(SbSpec {
            fs_allow: fs,
            // Minimal is sized for a program that reads input, writes
            // output and exits -- no rename, no mkdirat/symlinkat, no
            // socket family. Every real cache regenerator writes via
            // temp-file-plus-rename, so under Minimal they all died with
            // SIGSYS (ldconfig and depmod verified; the systemctl rules
            // additionally need AF_UNIX, though those only run online).
            // Build is the profile that covers filesystem mutation.
            syscall_allow: SyscallProfile::Build,
            seccomp_deny_action: pkg_sandbox::SeccompDenyAction::Fatal,
            net: NetMode::None,
            uid_map: current_user_to_root(),
            working_dir: self.root.clone(),
            env: Vec::new(),
            timeout: rule.timeout,
            hostname: None,
            sysroot: None,
            work_dir: None,
        })
    }

    /// Grant a read path, or drop it if it is not there. An absent read
    /// path is not an error -- the tool has nothing to read from it --
    /// but leaving it in `fs_allow` is, because the child opens every
    /// entry before exec and an ENOENT there kills the whole run.
    fn push_read(
        &self,
        fs: &mut Vec<FsRule>,
        path: &str,
        access: FsAccess,
    ) -> Result<(), ExecError> {
        let t = self.translate(path)?;
        if t.exists() {
            push_or_upgrade(fs, t, access);
        }
        Ok(())
    }

    /// Grant a write path as RW on its containing directory, creating
    /// that directory when absent.
    ///
    /// The declared path is where the *output* lands, and both landlock
    /// facts in the module docs point at the directory rather than the
    /// file: the file may not exist yet (ENOENT before exec), and a
    /// file-level grant carries no right to create the sibling temp file
    /// or rename over the target. A path that already is a directory
    /// (`/usr/share/mime`, `/var/cache/man`) is granted directly.
    ///
    /// Creating the directory is the runner's business rather than the
    /// composer's: a trigger that fires is about to write there, and in
    /// prebake the directory has to exist in the staged tree for the
    /// generated cache to ship at all. A creation failure is left to
    /// surface as the tool's own error rather than pre-empting it.
    fn push_write(&self, fs: &mut Vec<FsRule>, path: &str) -> Result<(), ExecError> {
        let t = self.translate(path)?;
        let dir = if t.is_dir() {
            t
        } else {
            match t.parent() {
                Some(p) if p.starts_with(&self.root) => p.to_path_buf(),
                _ => return Err(ExecError::PathEscape(path.to_string())),
            }
        };
        let _ = std::fs::create_dir_all(&dir);
        if dir.is_dir() {
            push_or_upgrade(fs, dir, FsAccess::RW);
        }
        Ok(())
    }

    fn build_command(
        &self,
        rule: &TriggerRule,
        inv: &ParamInvocation,
    ) -> Result<SbCommand, ExecError> {
        let mut args = Vec::with_capacity(rule.command.args.len() + inv.extra_args.len());
        for arg in &rule.command.args {
            args.push(self.translate_static_arg(arg)?);
        }
        for extra in &inv.extra_args {
            match extra {
                ExtraArg::Path(p) => {
                    args.push(self.translate_path(p)?.to_string_lossy().into_owned())
                }
                ExtraArg::Literal(s) => args.push(s.clone()),
            }
        }
        Ok(SbCommand {
            program: self.translate(&rule.command.program)?,
            args,
            cwd: None,
        })
    }

    /// Re-root an absolute rule path beneath `self.root`. The re-root is
    /// the Prebake security boundary, so a path that would not stay
    /// confined under `root` -- an absolute escape (`//x`) or any `..`
    /// component -- is rejected as `ExecError::PathEscape` rather than
    /// silently resolving above the staging tree. In Online mode
    /// (`root = "/"`) the join is a no-op for confined paths.
    pub(crate) fn translate(&self, p: &str) -> Result<PathBuf, ExecError> {
        let stripped = p.strip_prefix('/').unwrap_or(p);
        if stripped.is_empty() {
            return Ok(self.root.clone());
        }
        for c in Path::new(stripped).components() {
            if !matches!(c, Component::Normal(_) | Component::CurDir) {
                return Err(ExecError::PathEscape(p.to_string()));
            }
        }
        Ok(self.root.join(stripped))
    }

    fn translate_path(&self, p: &Path) -> Result<PathBuf, ExecError> {
        self.translate(&p.to_string_lossy())
    }

    /// Re-root a static `command.args` entry that names an FHS path.
    ///
    /// Rules bake absolute paths straight into their arg vector
    /// (`update-mime-database /usr/share/mime`). Untranslated, Prebake
    /// hands the tool the real host path -- which is not in `fs_allow`,
    /// since `build_spec` only ever adds the re-rooted equivalent -- and
    /// landlock denies it. `program` and resolver-derived `ExtraArg::Path`
    /// were already translated; this closes the third case.
    ///
    /// A leading `/` is the whole test. Every other arg in the default
    /// ruleset is a flag or subcommand (`-a`, `update`, `daemon-reload`,
    /// `--preset-mode=enable-only`), none of which start with one. An
    /// embedded path (`--datadir=/usr/share`) would still slip through;
    /// closing that properly means teaching `triggers_core::Command` to
    /// mark which args are path-shaped, which is that crate's call.
    fn translate_static_arg(&self, arg: &str) -> Result<String, ExecError> {
        if !arg.starts_with('/') {
            return Ok(arg.to_string());
        }
        Ok(self.translate(arg)?.to_string_lossy().into_owned())
    }
}

fn escape_result(name: String, e: ExecError, start: Instant) -> TriggerResult {
    result(name, ExecStatus::Error(e), start)
}

fn result(name: String, status: ExecStatus, start: Instant) -> TriggerResult {
    TriggerResult {
        rule_name: name,
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
        duration: start.elapsed(),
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
        None => ExecStatus::Error(ExecError::NoExitInfo),
    }
}

fn result_name(base: &str, inv: &ParamInvocation) -> String {
    let suffix = inv.extra_args.iter().find_map(|e| match e {
        ExtraArg::Path(p) => Some(p.display().to_string()),
        ExtraArg::Literal(_) => None,
    });
    match suffix {
        Some(s) => format!("{base}({s})"),
        None => base.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translate_online_is_identity() {
        let r = open(RunMode::Online, Path::new("/"));
        assert_eq!(
            r.translate("/usr/bin/ldconfig").unwrap(),
            PathBuf::from("/usr/bin/ldconfig")
        );
        assert_eq!(r.translate("/").unwrap(), PathBuf::from("/"));
    }

    #[test]
    fn translate_prebake_reroots_under_staging() {
        let r = open(RunMode::Prebake, Path::new("/staging/x"));
        assert_eq!(
            r.translate("/usr/bin/ldconfig").unwrap(),
            PathBuf::from("/staging/x/usr/bin/ldconfig")
        );
        assert_eq!(r.translate("/").unwrap(), PathBuf::from("/staging/x"));
    }

    #[test]
    fn translate_rejects_parent_components() {
        // Even in Online mode (root = "/") a `..` escapes the re-root, so
        // it is rejected rather than resolved.
        let r = open(RunMode::Prebake, Path::new("/staging/x"));
        for bad in [
            "/usr/share/icons/../../etc",
            "/../etc/passwd",
            "/usr/../../etc",
            "//etc/passwd",
        ] {
            assert!(
                matches!(r.translate(bad), Err(ExecError::PathEscape(_))),
                "expected PathEscape for {bad}"
            );
        }
        // A bare `.` segment is harmless and stays confined.
        assert_eq!(
            r.translate("/usr/./bin").unwrap(),
            PathBuf::from("/staging/x/usr/bin")
        );
    }

    #[test]
    fn build_command_rejects_parent_in_derived_path() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "install-info".to_string(),
            watch: vec![PathPattern::new("/usr/share/info/**")],
            command: Command::new("/usr/bin/install-info", vec![]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let inv = ParamInvocation {
            extra_args: vec![ExtraArg::Path(PathBuf::from("/usr/share/info/../../etc/shadow"))],
        };
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        assert!(matches!(
            runner.build_command(&rule, &inv),
            Err(ExecError::PathEscape(_))
        ));
    }

    #[test]
    fn merge_access_is_union() {
        let m = merge_access(FsAccess::RO, FsAccess::RW);
        assert!(m.read && m.write && !m.execute);
        let m = merge_access(FsAccess::RX, FsAccess::RW);
        assert!(m.read && m.write && m.execute);

        // Asymmetric inputs to ensure each field's union is a true OR,
        // not an AND -- otherwise mutating `||` to `&&` slips by when
        // both sides happen to agree on every field.
        let write_only = FsAccess { read: false, write: true, execute: false };
        let read_only = FsAccess { read: true, write: false, execute: false };
        let m = merge_access(write_only, read_only);
        assert!(m.read, "read should be true: false || true");
        assert!(m.write, "write should be true: true || false");
        assert!(!m.execute, "execute should remain false: false || false");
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
        assert_eq!(
            classify(pkg_sandbox::ExitStatus { code: None, signal: None, timed_out: false }),
            ExecStatus::Error(ExecError::NoExitInfo)
        );
    }

    #[test]
    fn exec_error_display_distinguishes_variants() {
        assert_eq!(
            ExecError::Spawn("clone3 EPERM".to_string()).to_string(),
            "sandbox spawn failed: clone3 EPERM"
        );
        assert_eq!(
            ExecError::NoExitInfo.to_string(),
            "process exited with no code or signal"
        );
        assert_eq!(
            ExecError::PathEscape("/usr/../etc".to_string()).to_string(),
            "path escapes the re-root boundary: /usr/../etc"
        );
    }

    #[test]
    fn exec_status_is_success_predicate() {
        assert!(ExecStatus::Success.is_success());
        assert!(!ExecStatus::NonZero(1).is_success());
        assert!(!ExecStatus::TimedOut.is_success());
    }

    fn stage_rule(read_paths: Vec<String>, write_paths: Vec<String>) -> triggers_core::TriggerRule {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        TriggerRule {
            name: "fanout".to_string(),
            watch: vec![PathPattern::new("/never/**")],
            command: Command::new("/usr/bin/true", vec![]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec { read_paths, write_paths },
        }
    }

    fn stage_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "triggers-runner-unit-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn access_for(spec: &SbSpec, p: &Path) -> Option<FsAccess> {
        spec.fs_allow.iter().find(|r| r.path == p).map(|r| r.access)
    }

    #[test]
    fn build_spec_threads_read_and_write_paths_through_translate() {
        let stage = stage_dir("threads");
        std::fs::create_dir_all(stage.join("usr/share/icons")).unwrap();
        std::fs::create_dir_all(stage.join("var/cache/icons")).unwrap();

        let rule = stage_rule(
            vec!["/usr/share/icons".into()],
            vec!["/var/cache/icons".into(), "/usr".into()],
        );
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&rule).unwrap();

        assert_eq!(
            access_for(&spec, &stage.join("usr/share/icons")),
            Some(FsAccess::RO)
        );
        assert_eq!(
            access_for(&spec, &stage.join("var/cache/icons")),
            Some(FsAccess::RW)
        );

        let usr = access_for(&spec, &stage.join("usr")).expect("baseline /usr rule");
        assert!(usr.read && usr.write && usr.execute, "RX baseline upgraded by the write path");
        let _ = std::fs::remove_dir_all(&stage);
    }

    // The bug that killed every rule in the ruleset: the child opens each
    // fs_allow path before exec, so a read path that is not there is a
    // fatal ENOENT rather than an unused grant.
    #[test]
    fn a_read_path_that_does_not_exist_is_dropped_not_granted() {
        let stage = stage_dir("readmissing");
        std::fs::create_dir_all(stage.join("usr")).unwrap();

        let rule = stage_rule(vec!["/usr/share/fonts".into()], vec![]);
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&rule).unwrap();

        assert_eq!(access_for(&spec, &stage.join("usr/share/fonts")), None);
        assert!(
            spec.fs_allow.iter().all(|r| r.path.exists()),
            "every granted path must exist: {:?}",
            spec.fs_allow
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    // ldconfig's declared write set is /etc/ld.so.cache and its `~` temp
    // sibling. Neither is a directory, the temp one never exists outside
    // a run, and a file-level grant would not carry the right to create
    // or rename it -- so both must resolve to /etc.
    #[test]
    fn write_paths_grant_the_containing_directory() {
        let stage = stage_dir("writedir");
        std::fs::create_dir_all(stage.join("etc")).unwrap();
        std::fs::write(stage.join("etc/ld.so.cache"), b"x").unwrap();

        let rule = stage_rule(
            vec![],
            vec!["/etc/ld.so.cache".into(), "/etc/ld.so.cache~".into()],
        );
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&rule).unwrap();

        assert_eq!(access_for(&spec, &stage.join("etc")), Some(FsAccess::RW));
        // The cache file keeps only the RO baseline grant; the right to
        // write it comes from the directory rule above.
        assert_eq!(
            access_for(&spec, &stage.join("etc/ld.so.cache")),
            Some(FsAccess::RO)
        );
        assert_eq!(access_for(&spec, &stage.join("etc/ld.so.cache~")), None);
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn a_write_path_that_is_a_directory_is_granted_directly() {
        let stage = stage_dir("writedirdirect");
        std::fs::create_dir_all(stage.join("usr/share/mime")).unwrap();

        let rule = stage_rule(vec![], vec!["/usr/share/mime".into()]);
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&rule).unwrap();

        assert_eq!(
            access_for(&spec, &stage.join("usr/share/mime")),
            Some(FsAccess::RW),
            "the declared directory itself, not its parent"
        );
        assert_eq!(access_for(&spec, &stage.join("usr/share")), None);
        let _ = std::fs::remove_dir_all(&stage);
    }

    // mandb's target /var/cache/man need not exist in a staged tree yet.
    // Rule data does not say whether an absent path is a file or a
    // directory, so it is treated as a file: the parent is created and
    // granted, and landlock's recursion covers the target the tool then
    // creates beneath it.
    #[test]
    fn a_missing_write_path_creates_and_grants_its_parent() {
        let stage = stage_dir("writecreate");
        let rule = stage_rule(vec![], vec!["/var/cache/man".into()]);
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&rule).unwrap();

        let parent = stage.join("var/cache");
        assert!(parent.is_dir(), "write parent created under the stage");
        assert_eq!(access_for(&spec, &parent), Some(FsAccess::RW));
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn creating_a_write_directory_never_reaches_outside_the_root() {
        let stage = stage_dir("writeescape");
        let rule = stage_rule(vec![], vec!["/../outside/cache".into()]);
        let runner = open(RunMode::Prebake, &stage);
        assert!(matches!(
            runner.build_spec(&rule),
            Err(ExecError::PathEscape(_))
        ));
        assert!(
            !stage.parent().unwrap().join("outside").exists(),
            "must not have created anything above the stage root"
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    // Prebake sandboxes always; Online sandboxes only when it is not
    // really online, which is decided by the root and not the label.
    #[test]
    fn confinement_follows_the_root_not_just_the_mode() {
        assert!(!open(RunMode::Online, Path::new("/")).confined());
        assert!(open(RunMode::Online, Path::new("/mnt/target")).confined());
        assert!(open(RunMode::Prebake, Path::new("/")).confined());
        assert!(open(RunMode::Prebake, Path::new("/stage")).confined());
    }

    #[test]
    fn the_syscall_profile_covers_filesystem_mutation() {
        let stage = stage_dir("profile");
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&stage_rule(vec![], vec![])).unwrap();
        // Minimal has no rename/mkdirat/symlinkat, so every
        // temp-file-plus-rename cache regenerator died with SIGSYS.
        assert_eq!(spec.syscall_allow, SyscallProfile::Build);
        let _ = std::fs::remove_dir_all(&stage);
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

    #[test]
    fn build_command_appends_path_extras_translated_under_root() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "install-info".to_string(),
            watch: vec![PathPattern::new("/usr/share/info/**")],
            command: Command::new("/usr/bin/install-info", vec![]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let inv = ParamInvocation {
            extra_args: vec![
                ExtraArg::Path(PathBuf::from("/usr/share/info/foo.info")),
                ExtraArg::Path(PathBuf::from("/usr/share/info/dir")),
            ],
        };

        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner.build_command(&rule, &inv).unwrap();
        assert_eq!(cmd.program, PathBuf::from("/stage/usr/bin/install-info"));
        assert_eq!(
            cmd.args,
            vec![
                "/stage/usr/share/info/foo.info".to_string(),
                "/stage/usr/share/info/dir".to_string(),
            ]
        );
    }

    #[test]
    fn build_command_preserves_static_args_then_appends_literals() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "semodule".to_string(),
            watch: vec![PathPattern::new("/usr/share/selinux/packages/*.pp")],
            command: Command::new("/usr/sbin/semodule", vec!["-i".to_string()]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let inv = ParamInvocation {
            extra_args: vec![
                ExtraArg::Path(PathBuf::from("/usr/share/selinux/packages/foo.pp")),
                ExtraArg::Literal("--verbose".to_string()),
            ],
        };
        let runner = open(RunMode::Online, Path::new("/"));
        let cmd = runner.build_command(&rule, &inv).unwrap();
        assert_eq!(
            cmd.args,
            vec![
                "-i".to_string(),
                "/usr/share/selinux/packages/foo.pp".to_string(),
                "--verbose".to_string(),
            ]
        );
    }

    // The blocker: two default rules bake an FHS path into command.args
    // (update-mime-database, glib-compile-schemas). Left untranslated,
    // Prebake hands the tool the real host path, which build_spec never
    // put in fs_allow, and landlock denies it.
    #[test]
    fn prebake_re_roots_a_path_baked_into_static_args() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "update-mime-database".to_string(),
            watch: vec![PathPattern::new("/usr/share/mime/**")],
            command: Command::new(
                "/usr/bin/update-mime-database",
                vec!["/usr/share/mime".to_string()],
            ),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let inv = ParamInvocation {
            extra_args: Vec::new(),
        };
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner.build_command(&rule, &inv).unwrap();
        assert_eq!(cmd.program, PathBuf::from("/stage/usr/bin/update-mime-database"));
        assert_eq!(cmd.args, vec!["/stage/usr/share/mime".to_string()]);
    }

    #[test]
    fn online_mode_leaves_a_static_path_arg_alone() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "glib-compile-schemas".to_string(),
            watch: vec![PathPattern::new("/usr/share/glib-2.0/schemas/**")],
            command: Command::new(
                "/usr/bin/glib-compile-schemas",
                vec!["/usr/share/glib-2.0/schemas".to_string()],
            ),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let runner = open(RunMode::Online, Path::new("/"));
        let cmd = runner
            .build_command(
                &rule,
                &ParamInvocation {
                    extra_args: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(cmd.args, vec!["/usr/share/glib-2.0/schemas".to_string()]);
    }

    // Flags and subcommands must survive verbatim -- re-rooting one would
    // corrupt the invocation.
    #[test]
    fn static_args_that_are_not_paths_pass_through_untouched() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "systemctl-preset".to_string(),
            watch: vec![PathPattern::new("/usr/lib/systemd/system/**")],
            command: Command::new(
                "/usr/bin/systemctl",
                vec![
                    "preset-all".to_string(),
                    "--preset-mode=enable-only".to_string(),
                    "-q".to_string(),
                ],
            ),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner
            .build_command(
                &rule,
                &ParamInvocation {
                    extra_args: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(
            cmd.args,
            vec![
                "preset-all".to_string(),
                "--preset-mode=enable-only".to_string(),
                "-q".to_string(),
            ]
        );
    }

    // Static args go through the same escape guard as every other path.
    #[test]
    fn a_static_arg_that_escapes_the_root_is_rejected() {
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "evil".to_string(),
            watch: vec![PathPattern::new("/usr/share/mime/**")],
            command: Command::new("/usr/bin/tool", vec!["/usr/../../etc/shadow".to_string()]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
        };
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let err = runner
            .build_command(
                &rule,
                &ParamInvocation {
                    extra_args: Vec::new(),
                },
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::PathEscape(_)), "got {err:?}");
    }

    // Every default rule's static args must survive Prebake: paths
    // re-rooted, everything else verbatim.
    #[test]
    fn the_default_ruleset_translates_cleanly_under_a_stage_root() {
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let inv = ParamInvocation {
            extra_args: Vec::new(),
        };
        let mut rerooted = 0;
        for rule in triggers_core::default_ruleset() {
            let cmd = runner.build_command(&rule, &inv).unwrap();
            for (before, after) in rule.command.args.iter().zip(&cmd.args) {
                if before.starts_with('/') {
                    assert_eq!(*after, format!("/stage{before}"), "{}", rule.name);
                    rerooted += 1;
                } else {
                    assert_eq!(after, before, "{}", rule.name);
                }
            }
        }
        assert_eq!(rerooted, 2, "update-mime-database and glib-compile-schemas");
    }

    #[test]
    fn result_name_suffixes_first_path_extra() {
        let inv = ParamInvocation {
            extra_args: vec![
                ExtraArg::Path(PathBuf::from("/usr/share/icons/hicolor")),
            ],
        };
        assert_eq!(
            result_name("gtk-update-icon-cache", &inv),
            "gtk-update-icon-cache(/usr/share/icons/hicolor)"
        );
    }

    #[test]
    fn result_name_is_bare_when_no_path_extras() {
        let inv = ParamInvocation { extra_args: vec![] };
        assert_eq!(result_name("ldconfig", &inv), "ldconfig");

        let inv = ParamInvocation {
            extra_args: vec![ExtraArg::Literal("only-literal".into())],
        };
        assert_eq!(result_name("ldconfig", &inv), "ldconfig");
    }
}
