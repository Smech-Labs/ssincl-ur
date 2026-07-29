//! Runner: turns a list of affected `TriggerRule`s into `TriggerResult`s.
//!
//! Each rule is dispatched in its own sandbox via `pkg_sandbox`. There is
//! no shared state between triggers and no implicit ordering beyond the
//! input order -- if `affected_rules` produced them in that order, we
//! preserve it.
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
//! Sandbox FS rules: `read_paths` map to `FsAccess::RO`, `write_paths` to
//! `FsAccess::RW`. A baseline of `/usr` RX and `/etc/ld.so.cache` RO
//! (translated under `root`) is added so dynamically-linked trigger
//! binaries can actually exec; without this every trigger would be
//! denied at landlock load. If a rule explicitly lists one of these
//! baseline paths in its write set, the access mode is upgraded rather
//! than duplicated -- `pkg_sandbox::SandboxSpec::validate` rejects
//! duplicate `fs_allow` paths.
//!
//! Parameter substitution: three rules in the default ruleset
//! (`gtk-update-icon-cache`, `semodule`, `install-info`) need an
//! argument derived from the matched paths. `run_with_changes`
//! consults `crate::resolver` to compute per-rule invocations; each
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
    Error(ExecError),
}

impl ExecStatus {
    pub fn is_success(&self) -> bool {
        matches!(self, ExecStatus::Success)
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
    /// rules (gtk-update-icon-cache, semodule, install-info) need
    /// per-match arguments that this shorthand does not provide -- they
    /// fire zero times. For full coverage of the default ruleset, callers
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

    fn dispatch(&self, rule: &TriggerRule, inv: &ParamInvocation) -> TriggerResult {
        let start = Instant::now();
        let name = result_name(&rule.name, inv);
        let spec = match self.build_spec(rule) {
            Ok(spec) => spec,
            Err(e) => return escape_result(name, e, start),
        };
        let cmd = match self.build_command(rule, inv) {
            Ok(cmd) => cmd,
            Err(e) => return escape_result(name, e, start),
        };
        let (status, stdout, stderr) = match spawn_command(spec, cmd) {
            Ok(o) => {
                let SbOutput { status, stdout, stderr } = o;
                (classify(status), stdout, stderr)
            }
            Err(e) => (
                ExecStatus::Error(ExecError::Spawn(e.to_string())),
                Vec::new(),
                Vec::new(),
            ),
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
        push_or_upgrade(&mut fs, self.translate("/usr")?, FsAccess::RX);
        push_or_upgrade(&mut fs, self.translate("/etc/ld.so.cache")?, FsAccess::RO);
        for p in &rule.sandbox.read_paths {
            push_or_upgrade(&mut fs, self.translate(p)?, FsAccess::RO);
        }
        for p in &rule.sandbox.write_paths {
            push_or_upgrade(&mut fs, self.translate(p)?, FsAccess::RW);
        }

        Ok(SbSpec {
            fs_allow: fs,
            syscall_allow: SyscallProfile::Minimal,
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
    TriggerResult {
        rule_name: name,
        status: ExecStatus::Error(e),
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
        let spec = runner.build_spec(&rule).unwrap();

        let by_path = |p: &str| {
            spec.fs_allow
                .iter()
                .find(|r| r.path == Path::new(p))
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
