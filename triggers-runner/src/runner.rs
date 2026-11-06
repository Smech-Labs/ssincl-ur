//! Turns affected `TriggerRule`s into `TriggerResult`s, in input order.
//!
//! A confined run binds the stage's `SYSROOT_BINDS` over the child's `/`, so
//! rule paths are canonical and pass through unchanged; the parent, outside
//! that namespace, reaches the stage only through `resolve` and `staged`.
//! Two landlock facts shape the grants: every `fs_allow` path is opened
//! before exec, so an absent one is a fatal ENOENT; and a file-level grant
//! lacks MAKE_REG/REFER, so a write path is granted as its directory.
//! A parameterized rule fires once per argument set `resolver` derives, and
//! each result is named `rule(path)`.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use pkg_sandbox::{
    Command as SbCommand, FsAccess, FsRule, NetMode, SandboxSpec as SbSpec, SyscallProfile,
    spawn_command_streaming,
};
use triggers_core::TriggerRule;

use crate::direct;
use crate::tail::Tail;
use crate::resolver::{self, ExtraArg, ParamInvocation};
use crate::uid::current_user_to_root;

/// The staged subtrees bound over the child's `/`; a rule path must lie under
/// one. `run` holds no rule paths but is bound so the tree reads as never
/// booted: sd_booted(3) is access("/run/systemd/system").
const SYSROOT_BINDS: &[&str] = &["usr", "etc", "var", "run"];

/// Rules that address a running manager or a live machine, which a staged tree
/// does not have. `systemd-sysusers` is deliberately absent: prebaking accounts
/// into the image is the point.
const ONLINE_ONLY: &[&str] = &[
    "systemctl-daemon-reload",
    "systemctl-daemon-reexec",
    "systemd-tmpfiles",
    "boot-manager-update",
    "sshd-try-restart",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Online,
    Prebake,
}

/// What a staged tree's trigger inputs are dated; 1 because tools read 0 as unset.
/// An image that re-dates its tree must use this too, or fc-cache's caches go stale.
pub const STAGED_EPOCH_SECS: u64 = 1;

/// Set `path`, and everything beneath it when it is a real directory, to
/// `secs`. This runs in the parent, where an absolute symlink in the stage
/// resolves against the host, so links are pinned themselves and never
/// followed, and nothing is opened. A failing entry is skipped rather than
/// abandoning the rest of the walk.
fn pin_mtimes(path: &Path, secs: u64) {
    let Ok(md) = std::fs::symlink_metadata(path) else {
        return;
    };
    if md.is_dir() {
        for e in std::fs::read_dir(path).into_iter().flatten().flatten() {
            pin_mtimes(&e.path(), secs);
        }
    }
    set_times_nofollow(path, secs);
}

#[allow(unsafe_code)]
fn set_times_nofollow(path: &Path, secs: u64) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let t = libc::timespec {
        tv_sec: secs as libc::time_t,
        tv_nsec: 0,
    };
    let times = [t, t];
    // SAFETY: a NUL-terminated path and the two-element array utimensat(2) reads.
    unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
}

#[derive(Debug, Clone)]
pub struct Runner {
    pub mode: RunMode,
    pub root: PathBuf,
    source_date_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecStatus {
    Success,
    NonZero(i32),
    Signaled(i32),
    TimedOut,
    /// Nothing ran because the rule does not apply here, today only because its
    /// command is not installed. Not a failure; the string is a reason for logs.
    Skipped(String),
    Error(ExecError),
}

impl ExecStatus {
    /// A trigger that ran and did not succeed; `Skipped` is not one.
    pub fn is_failure(&self) -> bool {
        !matches!(self, ExecStatus::Success | ExecStatus::Skipped(_))
    }
}

/// Why a trigger fire produced no exit verdict. Strings are for logs only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    Spawn(String),
    NoExitInfo,
    /// A rule path, derived path or resolved link lands outside
    /// `SYSROOT_BINDS`, where the child sees the host. Carries the raw path.
    PathEscape(String),
    /// A `SYSROOT_BINDS` entry of the stage is missing or not a real directory,
    /// so the child would see a host subtree. Carries the offending subtree.
    SysrootIncomplete(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Spawn(s) => write!(f, "failed to start trigger: {s}"),
            ExecError::NoExitInfo => f.write_str("process exited with no code or signal"),
            ExecError::PathEscape(p) => {
                write!(f, "path is outside the sandboxed view: {p}")
            }
            ExecError::SysrootIncomplete(r) => {
                write!(f, "staged tree cannot be presented as /: {r}")
            }
        }
    }
}

impl std::error::Error for ExecError {}

#[derive(Debug, Clone)]
pub struct TriggerResult {
    pub rule_name: String,
    /// The argv that ran, derived arguments included; the static command when
    /// the run never got as far as building one.
    pub argv: Vec<String>,
    pub status: ExecStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
}

pub fn open(mode: RunMode, root: &Path) -> Runner {
    Runner {
        mode,
        root: root.to_path_buf(),
        source_date_epoch: None,
    }
}

impl Runner {
    /// Hand Prebake triggers `SOURCE_DATE_EPOCH=secs`, so a tool that dates
    /// its output (sysusers' shadow lastchg) stops reading the clock. Ignored
    /// Online: a live install is dated by the live clock.
    pub fn with_source_date_epoch(mut self, secs: u64) -> Runner {
        self.source_date_epoch = Some(secs);
        self
    }

    /// `run_with_changes` with no changed paths: parameterized rules report a skip.
    pub fn run(&mut self, affected: &[&TriggerRule]) -> Vec<TriggerResult> {
        self.run_with_changes(affected, &[])
    }

    /// Dispatch each affected rule; see the module docs for parameterized ones.
    pub fn run_with_changes(
        &mut self,
        affected: &[&TriggerRule],
        changed: &[PathBuf],
    ) -> Vec<TriggerResult> {
        let mut out: Vec<TriggerResult> = Vec::with_capacity(affected.len());
        // fc-cache records the mtime of the directories it scans, and a fresh
        // stage's mtimes are `now`; pinning makes the cache reproducible. Never
        // against `/`, whose mtimes are the live system's.
        if self.root != Path::new("/") {
            let mut starts = std::collections::BTreeSet::new();
            for rule in affected {
                if ONLINE_ONLY.contains(&rule.name.as_str()) {
                    continue;
                }
                for r in &rule.sandbox.read_paths {
                    // Best effort by design: a path this tree does not carry,
                    // or one that escapes it, is left to the dispatch below.
                    if let Ok((p, true)) = self.canonical(r).and_then(|c| self.resolve(&c)) {
                        starts.insert(p);
                    }
                }
            }
            // A descendant sorts right after its ancestor, so one walk per
            // subtree: ldconfig's /usr already covers the font and man dirs.
            let mut walked: Option<PathBuf> = None;
            for p in starts {
                if walked.as_ref().is_some_and(|w| p.starts_with(w)) {
                    continue;
                }
                pin_mtimes(&self.staged(&p), STAGED_EPOCH_SECS);
                walked = Some(p);
            }
        }
        for rule in affected {
            let start = Instant::now();
            // One outcome per rule, run or not, so a caller can reconcile the count.
            if self.confined() && ONLINE_ONLY.contains(&rule.name.as_str()) {
                out.push(result(
                    rule.name.clone(),
                    static_argv(rule),
                    ExecStatus::Skipped("online-only rule, not run offline".into()),
                    start,
                ));
                continue;
            }
            let matched: Vec<&Path> = changed
                .iter()
                .filter(|p| rule.matches_path(p))
                .map(|p| p.as_path())
                .collect();
            // `changed` carries removed paths too, already unlinked: naming one
            // fails the tool (`systemctl preset gone.service`). A rule that
            // only had removals has nothing to act on, including depmod,
            // whose bare fallback would rebuild the running kernel's modules.
            let present: Vec<&Path> = matched
                .iter()
                .copied()
                .filter(|p| std::fs::symlink_metadata(self.staged(p)).is_ok())
                .collect();
            let derived = match resolver::derive(&rule.name, &present, &self.root) {
                None => resolver::derive(&rule.name, &matched, &self.root).map(|_| Vec::new()),
                d => d,
            };
            let derived = match derived {
                Some(invocations) if rule.name == "systemctl-preset" => {
                    let (invocations, held) = self.free_alias_slots(invocations);
                    let any_held = !held.is_empty();
                    for (unit, why) in held {
                        out.push(result(
                            format!("{}({unit})", rule.name),
                            static_argv(rule),
                            ExecStatus::Skipped(why),
                            start,
                        ));
                    }
                    if any_held && invocations.is_empty() {
                        continue;
                    }
                    Some(invocations)
                }
                d => d,
            };
            match derived {
                Some(invocations) if invocations.is_empty() => out.push(result(
                    rule.name.clone(),
                    static_argv(rule),
                    ExecStatus::Skipped("no matching paths to act on".into()),
                    start,
                )),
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

    /// Drop each named unit whose `Alias=` slot another unit holds, with why:
    /// `systemctl preset` exits 1 on it (triggers.md, "An `Alias=` is a slot
    /// one unit holds"). Names are sorted, so a tie goes to the first.
    fn free_alias_slots(
        &self,
        invocations: Vec<ParamInvocation>,
    ) -> (Vec<ParamInvocation>, Vec<(String, String)>) {
        let mut claimed: BTreeMap<String, String> = BTreeMap::new();
        let mut held = Vec::new();
        let kept = invocations
            .into_iter()
            .filter_map(|inv| {
                let extra_args: Vec<ExtraArg> = inv
                    .extra_args
                    .into_iter()
                    .filter(|arg| {
                        let ExtraArg::Literal(unit) = arg else { return true };
                        let Some((alias, holder)) = self.alias_holder(unit, &mut claimed) else {
                            return true;
                        };
                        held.push((unit.clone(), format!("{alias} is held by {holder}; {unit} left as it is")));
                        false
                    })
                    .collect();
                (!extra_args.is_empty()).then_some(ParamInvocation { extra_args })
            })
            .collect();
        (kept, held)
    }

    /// The first alias `unit` claims that something else holds, and what
    /// holds it; else `None`, and the unit's aliases are claimed for the batch.
    fn alias_holder(&self, unit: &str, claimed: &mut BTreeMap<String, String>) -> Option<(String, String)> {
        if resolver::is_template(unit) {
            return None;
        }
        // A unit named by an alias symlink in /usr reads as its target.
        let (file, exists) = self.resolve(&Path::new(resolver::UNIT_DIR).join(unit)).ok()?;
        if !exists {
            return None;
        }
        let real = file.file_name()?.to_string_lossy().into_owned();
        let text = std::fs::read_to_string(self.staged(&file)).ok()?;
        let aliases = resolver::install_aliases(&text);
        for alias in &aliases {
            let slot = Path::new("/etc/systemd/system").join(alias);
            let holder = match std::fs::read_link(self.staged(&slot)) {
                Ok(target) if target == Path::new("/dev/null") => Some("a mask".to_string()),
                Ok(target) => target
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| *n != unit && *n != real),
                Err(_) if std::fs::symlink_metadata(self.staged(&slot)).is_ok() => {
                    Some(format!("a file at {}", slot.display()))
                }
                Err(_) => claimed.get(alias).filter(|c| *c != unit).cloned(),
            };
            if let Some(holder) = holder {
                return Some((alias.clone(), holder));
            }
        }
        for alias in aliases {
            claimed.entry(alias).or_insert_with(|| unit.to_string());
        }
        None
    }

    /// Prebake always; Online only at `/`, since an alternate root is a staged
    /// tree and an unconfined tool would write through to the host.
    fn confined(&self) -> bool {
        self.mode == RunMode::Prebake || self.root != Path::new("/")
    }

    fn dispatch(&self, rule: &TriggerRule, inv: &ParamInvocation) -> TriggerResult {
        let start = Instant::now();
        let name = result_name(&rule.name, inv);
        let cmd = match self.build_command(rule, inv) {
            Ok(cmd) => cmd,
            Err(e) => return result(name, static_argv(rule), ExecStatus::Error(e), start),
        };
        let argv = argv(cmd.program.display(), &cmd.args);
        let installed = match self.resolve(&cmd.program) {
            Ok((_, exists)) => exists,
            Err(e) => return result(name, argv, ExecStatus::Error(e), start),
        };
        if !installed {
            return result(
                name,
                argv,
                ExecStatus::Skipped(format!("command not installed: {}", cmd.program.display())),
                start,
            );
        }
        let (status, stdout, stderr) = if self.confined() {
            let spec = match self.build_spec(rule) {
                Ok(spec) => spec,
                Err(e) => return result(name, argv, ExecStatus::Error(e), start),
            };
            let (out, err) = (Tail::default(), Tail::default());
            match spawn_command_streaming(spec, cmd, out.clone(), err.clone()) {
                Ok(status) => (classify(status), out.take(), err.take()),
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
            argv,
            status,
            stdout,
            stderr,
            duration: start.elapsed(),
        }
    }

    fn build_spec(&self, rule: &TriggerRule) -> Result<SbSpec, ExecError> {
        self.check_sysroot()?;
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
            // Minimal has no rename or mkdirat, which every temp-file-plus-rename
            // cache regenerator needs.
            syscall_allow: SyscallProfile::Build,
            seccomp_deny_action: pkg_sandbox::SeccompDenyAction::Fatal,
            net: NetMode::None,
            uid_map: current_user_to_root(),
            // Both are in the child's post-bind view, where the staged
            // tree IS the root -- so `/`, not the host-side stage path.
            working_dir: PathBuf::from("/"),
            env: self.prebake_env(),
            timeout: rule.timeout,
            hostname: None,
            kernel: None,
            sysroot: Some(self.root.clone()),
            // var carries the cache targets: /var/cache/man,
            // /var/cache/fontconfig, /var/lib/texmf, the CA store.
            sysroot_binds: Some(SYSROOT_BINDS.iter().map(|s| s.to_string()).collect()),
            work_dir: None,
            // No work_dir, so no pivot and no scratch to place.
            scratch_base: None,
        })
    }

    fn prebake_env(&self) -> Vec<(String, String)> {
        match (self.mode, self.source_date_epoch) {
            (RunMode::Prebake, Some(secs)) => {
                vec![("SOURCE_DATE_EPOCH".to_string(), secs.to_string())]
            }
            _ => Vec::new(),
        }
    }

    /// Grant a read path, or drop it when absent (an absent grant is ENOENT).
    fn push_read(
        &self,
        fs: &mut Vec<FsRule>,
        path: &str,
        access: FsAccess,
    ) -> Result<(), ExecError> {
        let (resolved, exists) = self.resolve(&self.canonical(path)?)?;
        if exists {
            push_or_upgrade(fs, resolved, access);
        }
        Ok(())
    }

    /// Grant a write path RW: the path itself when it is a directory, else its
    /// parent, created when absent so the generated cache can ship.
    fn push_write(&self, fs: &mut Vec<FsRule>, path: &str) -> Result<(), ExecError> {
        let (resolved, exists) = self.resolve(&self.canonical(path)?)?;
        let grant = if exists && self.staged(&resolved).is_dir() {
            resolved
        } else {
            match resolved.parent() {
                Some(c) => c.to_path_buf(),
                None => return Err(ExecError::PathEscape(path.to_string())),
            }
        };
        // The parent of a top-level entry is `/` itself, which is the
        // host's root under the bind -- never grantable.
        if !is_under_bind(&grant) {
            return Err(ExecError::PathEscape(path.to_string()));
        }
        // A grant that resolves to itself has no link anywhere in it, so
        // this creates inside the stage only and landlock opens the same
        // directory the child sees.
        if self.resolve(&grant)?.0 != grant {
            return Err(ExecError::PathEscape(path.to_string()));
        }
        let staged_dir = self.staged(&grant);
        let _ = std::fs::create_dir_all(&staged_dir);
        if staged_dir.is_dir() {
            push_or_upgrade(fs, grant, FsAccess::RW);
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
            args.push(self.canonical_arg(arg)?);
        }
        for extra in &inv.extra_args {
            match extra {
                ExtraArg::Path(p) => {
                    args.push(self.canonical(&p.to_string_lossy())?.to_string_lossy().into_owned())
                }
                ExtraArg::Literal(s) => args.push(s.clone()),
            }
        }
        Ok(SbCommand {
            program: self.canonical(&rule.command.program)?,
            args,
            cwd: None,
        })
    }

    /// Refuse a stage that cannot be presented as `/`. `pkg_sandbox` skips a
    /// missing bind source and binds through a symlinked one, showing the child a
    /// host subtree. Absent `etc`/`var`/`run` are created empty, which is true of
    /// a never-booted tree; absent `usr` means this is not a stage.
    fn check_sysroot(&self) -> Result<(), ExecError> {
        for sub in SYSROOT_BINDS {
            let p = self.root.join(sub);
            if *sub != "usr" && std::fs::symlink_metadata(&p).is_err() {
                let _ = std::fs::create_dir(&p);
            }
            if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                return Err(ExecError::SysrootIncomplete(p.to_string_lossy().into_owned()));
            }
        }
        Ok(())
    }

    /// Resolve `canonical`'s symlinks inside the stage the way the child
    /// will see them, re-anchoring an absolute target at the stage root
    /// instead of following it onto the host. Returns the resolved path and
    /// whether it exists; past the first absent component the rest is
    /// appended as written. Confined, a result outside `SYSROOT_BINDS` is a
    /// `PathEscape`: the child would resolve it to the host's tree.
    pub(crate) fn resolve(&self, canonical: &Path) -> Result<(PathBuf, bool), ExecError> {
        const MAX_LINKS: usize = 40;
        let escape = || ExecError::PathEscape(canonical.display().to_string());
        // Next component last; `None` is a `..` from a link target.
        fn steps(p: &Path) -> impl DoubleEndedIterator<Item = Option<std::ffi::OsString>> + '_ {
            p.components().filter_map(|c| match c {
                Component::Normal(n) => Some(Some(n.to_owned())),
                Component::ParentDir => Some(None),
                _ => None,
            })
        }
        let mut resolved = PathBuf::from("/");
        let mut pending: Vec<_> = steps(canonical).rev().collect();
        let mut links_left = MAX_LINKS;
        let mut exists = true;
        while let Some(step) = pending.pop() {
            let Some(name) = step else {
                resolved.pop();
                continue;
            };
            let next = resolved.join(name);
            // Checked even past a missing component: a later `..` can climb
            // back into the part that exists and reach a link there.
            let Some(md) = std::fs::symlink_metadata(self.staged(&next)).ok() else {
                exists = false;
                resolved = next;
                continue;
            };
            if !md.file_type().is_symlink() {
                resolved = next;
                continue;
            }
            let Some(left) = links_left.checked_sub(1) else {
                return Err(escape());
            };
            links_left = left;
            let target = std::fs::read_link(self.staged(&next)).map_err(|_| escape())?;
            if target.is_absolute() {
                resolved = PathBuf::from("/");
            }
            pending.extend(steps(&target).rev());
        }
        if self.confined() && !is_under_bind(&resolved) {
            return Err(escape());
        }
        Ok((resolved, exists))
    }

    /// Check a rule path is absolute, has no `..` and, confined, lies under
    /// `SYSROOT_BINDS`; return it with `.` components dropped.
    pub(crate) fn canonical(&self, p: &str) -> Result<PathBuf, ExecError> {
        let path = Path::new(p);
        let escapes = !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)));
        if escapes {
            return Err(ExecError::PathEscape(p.to_string()));
        }
        let cleaned: PathBuf = path
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        if self.confined() && !is_under_bind(&cleaned) {
            return Err(ExecError::PathEscape(p.to_string()));
        }
        Ok(cleaned)
    }

    /// A static arg starting with `/` is a path and gets `canonical`'s check;
    /// anything else is a flag or subcommand.
    fn canonical_arg(&self, arg: &str) -> Result<String, ExecError> {
        if !arg.starts_with('/') {
            return Ok(arg.to_string());
        }
        Ok(self.canonical(arg)?.to_string_lossy().into_owned())
    }

    /// Where the parent, outside the mount namespace, finds a canonical path.
    pub(crate) fn staged(&self, canonical: &Path) -> PathBuf {
        staged(&self.root, canonical)
    }
}

pub(crate) fn staged(root: &Path, canonical: &Path) -> PathBuf {
    root.join(canonical.strip_prefix("/").unwrap_or(canonical))
}

/// Whether a canonical path lands in one of the bound subtrees. `/usr`
/// itself counts, as does anything beneath it.
fn is_under_bind(p: &Path) -> bool {
    let mut parts = p.components();
    if parts.next() != Some(Component::RootDir) {
        return false;
    }
    match parts.next() {
        Some(Component::Normal(first)) => SYSROOT_BINDS.iter().any(|b| first == std::ffi::OsStr::new(b)),
        _ => false,
    }
}

fn result(name: String, argv: Vec<String>, status: ExecStatus, start: Instant) -> TriggerResult {
    TriggerResult {
        rule_name: name,
        argv,
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
        duration: start.elapsed(),
    }
}

/// The rule's command as written, for outcomes recorded before a real one
/// was built.
fn static_argv(rule: &TriggerRule) -> Vec<String> {
    argv(&rule.command.program, &rule.command.args)
}

fn argv(program: impl std::fmt::Display, args: &[String]) -> Vec<String> {
    std::iter::once(program.to_string()).chain(args.iter().cloned()).collect()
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

    // Under the bind a canonical path already names the staged one.
    #[test]
    fn canonical_paths_pass_through_unchanged_in_both_modes() {
        for r in [
            open(RunMode::Online, Path::new("/")),
            open(RunMode::Prebake, Path::new("/staging/x")),
        ] {
            assert_eq!(
                r.canonical("/usr/sbin/ldconfig").unwrap(),
                PathBuf::from("/usr/sbin/ldconfig")
            );
            assert_eq!(r.canonical("/usr/./bin").unwrap(), PathBuf::from("/usr/bin"));
        }
    }

    // What the parent stats is still under the stage -- it lives outside
    // the child's mount namespace and cannot see the bind.
    #[test]
    fn staged_maps_a_canonical_path_back_to_the_host_side_tree() {
        let r = open(RunMode::Prebake, Path::new("/staging/x"));
        assert_eq!(
            r.staged(Path::new("/usr/sbin/ldconfig")),
            PathBuf::from("/staging/x/usr/sbin/ldconfig")
        );
        assert_eq!(r.staged(Path::new("/")), PathBuf::from("/staging/x"));

        // Online at `/` makes it an identity.
        let r = open(RunMode::Online, Path::new("/"));
        assert_eq!(
            r.staged(Path::new("/usr/sbin/ldconfig")),
            PathBuf::from("/usr/sbin/ldconfig")
        );
    }

    #[test]
    fn canonical_rejects_relative_and_parent_components() {
        let r = open(RunMode::Prebake, Path::new("/staging/x"));
        for bad in [
            "/usr/share/icons/../../etc",
            "/../etc/passwd",
            "/usr/../../etc",
            "usr/share",
        ] {
            assert!(
                matches!(r.canonical(bad), Err(ExecError::PathEscape(_))),
                "expected PathEscape for {bad}"
            );
        }
    }

    // Only SYSROOT_BINDS come from the stage; anything else is the host's.
    #[test]
    fn confined_mode_rejects_a_path_outside_the_bound_subtrees() {
        let r = open(RunMode::Prebake, Path::new("/staging/x"));
        for outside in ["/tmp/scratch", "/root/.ssh/id_ed25519", "/proc/self/mem", "/"] {
            assert!(
                matches!(r.canonical(outside), Err(ExecError::PathEscape(_))),
                "expected PathEscape for {outside}"
            );
        }
        for inside in ["/usr/bin/true", "/etc/ld.so.cache", "/var/cache/man"] {
            assert!(r.canonical(inside).is_ok(), "expected ok for {inside}");
        }
    }

    // Unconfined runs on the live system, where there is no bound view
    // to be outside of.
    #[test]
    fn unconfined_mode_allows_any_absolute_path() {
        let r = open(RunMode::Online, Path::new("/"));
        assert!(r.canonical("/tmp/scratch").is_ok());
        assert!(r.canonical("/bin/sh").is_ok());
    }

    // Without the bind the child looks straight at the host, and a
    // trigger would regenerate the host's caches instead of the image's.
    #[test]
    fn a_stage_with_no_usr_refuses_to_dispatch() {
        let stage = stage_dir("nousr");
        std::fs::remove_dir(stage.join("usr")).unwrap();
        let r = open(RunMode::Prebake, &stage);
        assert!(matches!(
            r.check_sysroot(),
            Err(ExecError::SysrootIncomplete(_))
        ));

        std::fs::create_dir_all(stage.join("usr")).unwrap();
        assert!(r.check_sysroot().is_ok());
        let _ = std::fs::remove_dir_all(&stage);
    }

    // A check_sysroot dropped from build_spec used to pass every test: the
    // integration fixture stopped at "command not installed" first.
    #[test]
    fn build_spec_refuses_a_stage_with_no_usr() {
        let stage = stage_dir("specnousr");
        std::fs::remove_dir(stage.join("usr")).unwrap();
        let r = open(RunMode::Prebake, &stage);
        assert_eq!(
            r.build_spec(&stage_rule(vec![], vec![])).unwrap_err(),
            ExecError::SysrootIncomplete(stage.join("usr").display().to_string())
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    // Without run/ the bind is skipped and the host's /run shows through,
    // where sd_booted() is true and systemctl reaches the host manager.
    #[test]
    fn absent_etc_var_and_run_are_created_empty() {
        let stage = stage_dir("sysrootcreate");
        let r = open(RunMode::Prebake, &stage);
        r.build_spec(&stage_rule(vec![], vec![])).unwrap();
        for sub in ["etc", "var", "run"] {
            assert!(stage.join(sub).is_dir(), "{sub} not created");
        }
        let _ = std::fs::remove_dir_all(&stage);
    }

    // A symlinked bind source binds wherever it points on the host.
    #[test]
    fn a_symlinked_bind_source_is_refused() {
        let outside = stage_dir("sysrootlink-host");
        for sub in SYSROOT_BINDS {
            let stage = stage_dir(&format!("sysrootlink-{sub}"));
            let _ = std::fs::remove_dir(stage.join(sub));
            std::os::unix::fs::symlink(&outside, stage.join(sub)).unwrap();
            let r = open(RunMode::Prebake, &stage);
            assert_eq!(
                r.check_sysroot(),
                Err(ExecError::SysrootIncomplete(stage.join(sub).display().to_string())),
                "{sub}"
            );
            let _ = std::fs::remove_dir_all(&stage);
        }
        let _ = std::fs::remove_dir_all(&outside);
    }

    // A package shipping /var/cache/man -> <host dir> must not widen the
    // grant onto the host, nor get the parent to create directories there.
    #[test]
    fn a_write_path_through_a_link_out_of_the_stage_escapes() {
        let stage = stage_dir("writelink");
        let outside = stage_dir("writelink-host");
        std::fs::create_dir_all(stage.join("var")).unwrap();
        std::os::unix::fs::symlink(&outside, stage.join("var/cache")).unwrap();
        let r = open(RunMode::Prebake, &stage);
        for w in ["/var/cache/man", "/var/cache/fontconfig/x"] {
            assert!(
                matches!(
                    r.build_spec(&stage_rule(vec![], vec![w.into()])),
                    Err(ExecError::PathEscape(_))
                ),
                "{w}"
            );
        }
        assert!(!outside.join("fontconfig").exists(), "created on the host side");

        // A link to / is the fontconfig-cache shape from the review.
        std::fs::remove_file(stage.join("var/cache")).unwrap();
        std::fs::create_dir_all(stage.join("var/cache")).unwrap();
        std::os::unix::fs::symlink("/", stage.join("var/cache/man")).unwrap();
        assert!(matches!(
            r.build_spec(&stage_rule(vec![], vec!["/var/cache/man".into()])),
            Err(ExecError::PathEscape(_))
        ));
        assert!(matches!(
            r.build_spec(&stage_rule(vec!["/var/cache/man".into()], vec![])),
            Err(ExecError::PathEscape(_))
        ));
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&outside);
    }

    // A missing component followed by `..` used to end the link checks, so
    // `man -> zz/../evil/x` granted the stage's evil link, onto the host.
    #[test]
    fn a_link_reached_after_a_missing_component_and_dotdot_escapes() {
        let stage = stage_dir("dotdotlink");
        let outside = stage_dir("dotdotlink-host");
        std::fs::create_dir_all(stage.join("var/cache")).unwrap();
        std::os::unix::fs::symlink(&outside, stage.join("var/cache/evil")).unwrap();
        std::os::unix::fs::symlink("zz/../evil/x", stage.join("var/cache/man")).unwrap();
        let r = open(RunMode::Prebake, &stage);
        assert!(matches!(
            r.build_spec(&stage_rule(vec![], vec!["/var/cache/man".into()])),
            Err(ExecError::PathEscape(_))
        ));
        assert!(matches!(
            r.build_spec(&stage_rule(vec![], vec!["/var/cache/man/y/z".into()])),
            Err(ExecError::PathEscape(_))
        ));
        assert!(matches!(
            r.build_spec(&stage_rule(vec!["/var/cache/man".into()], vec![])),
            Err(ExecError::PathEscape(_))
        ));
        let prog = cmd_rule("prog", "/var/cache/man", &[]);
        assert!(!matches!(r.dispatch(&prog, &no_extras()).status, ExecStatus::Success));
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1, "only the usr fixture");
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&outside);
    }

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize
        }

        fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
            v[self.next() % v.len()]
        }

        fn rel(&mut self, names: &[&str], max: usize) -> String {
            let n = 1 + self.next() % max;
            (0..n).map(|_| self.pick(names)).collect::<Vec<_>>().join("/")
        }
    }

    /// The kernel's own walk of `rel` inside `stage`, `..` clamped at the
    /// stage root and absolute links re-anchored there: (dev, ino) and the
    /// path below the stage, or None when it cannot be opened.
    #[allow(unsafe_code)]
    fn kernel_resolve(stage: &Path, rel: &str) -> Option<((u64, u64), PathBuf)> {
        use std::os::unix::ffi::OsStrExt;
        let c = |p: &[u8]| std::ffi::CString::new(p).unwrap();
        let dir = unsafe {
            libc::open(
                c(stage.as_os_str().as_bytes()).as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(dir >= 0);
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS;
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir,
                c(rel.as_bytes()).as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        } as libc::c_int;
        unsafe { libc::close(dir) };
        if fd < 0 {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
        let real = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        unsafe { libc::close(fd) };
        let below = Path::new("/").join(real.strip_prefix(stage).unwrap());
        Some(((st.st_dev, st.st_ino), below))
    }

    // resolve() re-implements the kernel's walk; check it against openat2
    // over random trees of dirs, files, links with `..` and missing names.
    #[test]
    fn resolve_agrees_with_the_kernel_on_random_trees() {
        use std::os::unix::fs::MetadataExt;
        const TOPS: [&str; 4] = ["usr", "etc", "var", "run"];
        const NAMES: [&str; 4] = ["a", "b", "c", "zz"];
        const STEPS: [&str; 5] = ["a", "b", "c", "zz", ".."];
        let stage = stage_dir("differential");
        let r = open(RunMode::Prebake, &stage);
        for case in 0..300u64 {
            let mut rng = Lcg(case);
            let _ = std::fs::remove_dir_all(&stage);
            for top in TOPS {
                std::fs::create_dir_all(stage.join(top)).unwrap();
            }
            for _ in 0..12 {
                let rel = format!("{}/{}", rng.pick(&TOPS), rng.rel(&NAMES, 3));
                let path = Path::new(&rel);
                // Build without following links: a parent that is not a
                // real directory drops the entry.
                let mut at = stage.clone();
                let mut ok = true;
                for comp in path.parent().unwrap().components() {
                    at.push(comp);
                    match std::fs::symlink_metadata(&at) {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => ok = false,
                        Err(_) => std::fs::create_dir(&at).unwrap(),
                    }
                    if !ok {
                        break;
                    }
                }
                let leaf = stage.join(path);
                if !ok || std::fs::symlink_metadata(&leaf).is_ok() {
                    continue;
                }
                match rng.next() % 5 {
                    0 => std::fs::create_dir(&leaf).unwrap(),
                    1 => std::fs::write(&leaf, "f").unwrap(),
                    2 => {
                        let t = format!("/{}/{}", rng.pick(&TOPS), rng.rel(&STEPS, 3));
                        std::os::unix::fs::symlink(t, &leaf).unwrap()
                    }
                    3 => std::os::unix::fs::symlink(format!("/home/{}", rng.rel(&STEPS, 2)), &leaf)
                        .unwrap(),
                    _ => std::os::unix::fs::symlink(rng.rel(&STEPS, 4), &leaf).unwrap(),
                }
            }
            for _ in 0..20 {
                let rel = format!("{}/{}", rng.pick(&TOPS), rng.rel(&NAMES, 4));
                let canonical = Path::new("/").join(&rel);
                let ours = r.resolve(&canonical);
                match (kernel_resolve(&stage, &rel), &ours) {
                    (Some((id, _)), Ok((p, true))) => {
                        let m = std::fs::metadata(r.staged(p)).unwrap();
                        assert_eq!((m.dev(), m.ino()), id, "case {case}: {rel} -> {p:?}");
                    }
                    (Some((_, below)), Err(ExecError::PathEscape(_))) => {
                        assert!(!is_under_bind(&below), "case {case}: {rel} reaches {below:?}");
                    }
                    (Some((_, below)), other) => {
                        panic!("case {case}: {rel}: kernel {below:?}, resolve {other:?}")
                    }
                    (None, _) => {}
                }
                // What a grant relies on: no link anywhere in the result.
                if let Ok((p, _)) = &ours {
                    for prefix in p.ancestors() {
                        let link = std::fs::symlink_metadata(r.staged(prefix))
                            .is_ok_and(|m| m.file_type().is_symlink());
                        assert!(!link, "case {case}: {rel} -> {p:?} keeps link {prefix:?}");
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&stage);
    }

    // Real layouts carry intermediate links that stay inside the bound
    // view; refusing every link would break /usr/lib64 and /var/run.
    #[test]
    fn links_that_stay_inside_the_bound_view_resolve_and_are_granted() {
        let stage = stage_dir("innerlinks");
        std::fs::create_dir_all(stage.join("usr/lib/fontconfig")).unwrap();
        std::os::unix::fs::symlink("lib", stage.join("usr/lib64")).unwrap();
        std::fs::create_dir_all(stage.join("var")).unwrap();
        std::fs::create_dir_all(stage.join("run/lock")).unwrap();
        std::os::unix::fs::symlink("../run", stage.join("var/run")).unwrap();
        std::fs::create_dir_all(stage.join("etc")).unwrap();
        std::os::unix::fs::symlink("/usr/lib", stage.join("etc/abs")).unwrap();
        let r = open(RunMode::Prebake, &stage);

        let spec = r
            .build_spec(&stage_rule(
                vec!["/usr/lib64/fontconfig".into(), "/etc/abs/fontconfig".into()],
                vec!["/var/run/lock".into()],
            ))
            .unwrap();
        assert_eq!(access_for(&spec, Path::new("/usr/lib/fontconfig")), Some(FsAccess::RO));
        assert_eq!(access_for(&spec, Path::new("/run/lock")), Some(FsAccess::RW));
        assert_eq!(
            r.resolve(Path::new("/usr/lib64/absent/x")).unwrap(),
            (PathBuf::from("/usr/lib/absent/x"), false)
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn a_chain_of_max_links_still_resolves() {
        let stage = stage_dir("linkchain");
        std::fs::create_dir_all(stage.join("usr/target")).unwrap();
        std::os::unix::fs::symlink("target", stage.join("usr/l0")).unwrap();
        for n in 1..40 {
            std::os::unix::fs::symlink(format!("l{}", n - 1), stage.join(format!("usr/l{n}"))).unwrap();
        }
        let r = open(RunMode::Prebake, &stage);
        assert_eq!(
            r.resolve(Path::new("/usr/l39")).unwrap(),
            (PathBuf::from("/usr/target"), true)
        );
        std::os::unix::fs::symlink("l39", stage.join("usr/l40")).unwrap();
        assert!(r.resolve(Path::new("/usr/l40")).is_err());
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn a_link_loop_is_refused_not_followed_forever() {
        let stage = stage_dir("linkloop");
        std::os::unix::fs::symlink("b", stage.join("usr/a")).unwrap();
        std::os::unix::fs::symlink("a", stage.join("usr/b")).unwrap();
        let r = open(RunMode::Prebake, &stage);
        assert!(matches!(
            r.resolve(Path::new("/usr/a/x")),
            Err(ExecError::PathEscape(_))
        ));
        let _ = std::fs::remove_dir_all(&stage);
    }

    // A program linked out of the view would exec the host's binary.
    #[test]
    fn a_program_linked_out_of_the_view_is_not_dispatched() {
        let stage = stage_dir("proglink");
        std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("/bin/true", stage.join("usr/bin/tool")).unwrap();
        let mut rule = stage_rule(vec![], vec![]);
        rule.command = triggers_core::Command::new("/usr/bin/tool", vec![]);
        let out = open(RunMode::Prebake, &stage).run(&[&rule]);
        assert!(
            matches!(out[0].status, ExecStatus::Error(ExecError::PathEscape(_))),
            "{:?}",
            out[0].status
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    // The guard that stops an RW grant on the child's `/`, which is the
    // host's root: a write path whose parent is `/` itself.
    #[test]
    fn a_write_grant_on_the_view_root_is_refused() {
        let stage = stage_dir("writeroot");
        let r = open(RunMode::Prebake, &stage);
        std::fs::remove_dir(stage.join("usr")).unwrap();
        std::fs::write(stage.join("usr"), b"").unwrap();
        // usr is a file now, so /usr is granted by its parent: `/`.
        let mut fs = Vec::new();
        assert_eq!(
            r.push_write(&mut fs, "/usr"),
            Err(ExecError::PathEscape("/usr".into()))
        );
        assert!(fs.is_empty());

        let online = open(RunMode::Online, Path::new("/"));
        assert_eq!(
            online.push_write(&mut fs, "/"),
            Err(ExecError::PathEscape("/".into()))
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn build_command_rejects_parent_in_derived_path() {
        let rule = cmd_rule("install-info", "/usr/bin/install-info", &[]);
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
            "failed to start trigger: clone3 EPERM"
        );
        assert_eq!(
            ExecError::NoExitInfo.to_string(),
            "process exited with no code or signal"
        );
        assert_eq!(
            ExecError::PathEscape("/usr/../etc".to_string()).to_string(),
            "path is outside the sandboxed view: /usr/../etc"
        );
        assert_eq!(
            ExecError::SysrootIncomplete("/stage/usr".to_string()).to_string(),
            "staged tree cannot be presented as /: /stage/usr"
        );
    }

    #[test]
    fn only_a_run_that_did_not_succeed_is_a_failure() {
        assert!(ExecStatus::NonZero(1).is_failure());
        assert!(ExecStatus::TimedOut.is_failure());
        assert!(ExecStatus::Error(ExecError::NoExitInfo).is_failure());
        assert!(!ExecStatus::Success.is_failure());
        assert!(!ExecStatus::Skipped("n/a".into()).is_failure());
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
            priority: Default::default(),
        }
    }

    fn cmd_rule(name: &str, program: &str, args: &[&str]) -> triggers_core::TriggerRule {
        let mut r = stage_rule(vec![], vec![]);
        r.name = name.to_string();
        r.command = triggers_core::Command::new(program, args.iter().map(|a| a.to_string()).collect());
        r
    }

    fn no_extras() -> ParamInvocation {
        ParamInvocation { extra_args: Vec::new() }
    }

    fn stage_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "triggers-runner-unit-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        // Every confined dispatch requires a bindable usr/, so a stage
        // fixture without one is not a stage.
        std::fs::create_dir_all(p.join("usr")).unwrap();
        p
    }

    fn access_for(spec: &SbSpec, p: &Path) -> Option<FsAccess> {
        spec.fs_allow.iter().find(|r| r.path == p).map(|r| r.access)
    }

    #[test]
    fn build_spec_grants_read_and_write_paths() {
        let stage = stage_dir("threads");
        std::fs::create_dir_all(stage.join("usr/share/icons")).unwrap();
        std::fs::create_dir_all(stage.join("var/cache/icons")).unwrap();

        let rule = stage_rule(
            vec!["/usr/share/icons".into()],
            vec!["/var/cache/icons".into(), "/usr".into()],
        );
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&rule).unwrap();

        // Granted paths are canonical: they are resolved by the child,
        // inside the bound view, not by us.
        assert_eq!(
            access_for(&spec, Path::new("/usr/share/icons")),
            Some(FsAccess::RO)
        );
        assert_eq!(
            access_for(&spec, Path::new("/var/cache/icons")),
            Some(FsAccess::RW)
        );

        let usr = access_for(&spec, Path::new("/usr")).expect("baseline /usr rule");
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

        assert_eq!(access_for(&spec, Path::new("/usr/share/fonts")), None);
        assert!(
            spec.fs_allow.iter().all(|r| runner.staged(&r.path).exists()),
            "every granted path must exist in the stage: {:?}",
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

        assert_eq!(access_for(&spec, Path::new("/etc")), Some(FsAccess::RW));
        // The cache file keeps only the RO baseline grant; the right to
        // write it comes from the directory rule above.
        assert_eq!(
            access_for(&spec, Path::new("/etc/ld.so.cache")),
            Some(FsAccess::RO)
        );
        assert_eq!(access_for(&spec, Path::new("/etc/ld.so.cache~")), None);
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
            access_for(&spec, Path::new("/usr/share/mime")),
            Some(FsAccess::RW),
            "the declared directory itself, not its parent"
        );
        assert_eq!(access_for(&spec, Path::new("/usr/share")), None);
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

        assert!(
            stage.join("var/cache").is_dir(),
            "write parent created under the stage"
        );
        assert_eq!(access_for(&spec, Path::new("/var/cache")), Some(FsAccess::RW));
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn creating_a_write_directory_never_reaches_outside_the_bound_view() {
        let stage = stage_dir("writeescape");
        let runner = open(RunMode::Prebake, &stage);
        for bad in ["/../outside/cache", "/tmp/outside/cache"] {
            let rule = stage_rule(vec![], vec![bad.into()]);
            assert!(
                matches!(runner.build_spec(&rule), Err(ExecError::PathEscape(_))),
                "expected PathEscape for {bad}"
            );
        }
        assert!(
            !stage.parent().unwrap().join("outside").exists(),
            "must not have created anything above the stage root"
        );
        assert!(
            !Path::new("/tmp/outside").exists(),
            "must not have created anything outside the bound view"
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

    // A staged tree has never booted, and /run is how a tool finds that
    // out: sd_booted(3) is access("/run/systemd/system"). Leave the
    // host's /run showing through and systemctl believes a manager is
    // running, skips offline mode, and reaches for the host's live
    // /run/systemd/private.
    #[test]
    fn the_staged_run_is_bound_so_the_tree_reads_as_never_booted() {
        let stage = stage_dir("runbind");
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&stage_rule(vec![], vec![])).unwrap();
        let binds = spec.sysroot_binds.unwrap();
        assert!(binds.contains(&"run".to_string()), "binds: {binds:?}");
        let _ = std::fs::remove_dir_all(&stage);
    }

    // A stage under one of the bound subdirectories (/var/tmp/<x> is the
    // obvious place to put one) used to lose every bind after the `var` one,
    // because the sandbox resolved sources by path as it went. pkg-sandbox
    // now pins them as fds up front, so the declared order is what ships.
    #[test]
    fn the_declared_bind_set_survives_a_stage_under_a_bound_subdir() {
        let stage = std::env::temp_dir()
            .join(format!(
                "triggers-runner-bindorder-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ))
            .join("var/tmp/stage");
        for sub in SYSROOT_BINDS {
            std::fs::create_dir_all(stage.join(sub)).unwrap();
        }
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&stage_rule(vec![], vec![])).unwrap();
        assert_eq!(spec.sysroot_binds.unwrap(), SYSROOT_BINDS.to_vec());
        let _ = std::fs::remove_dir_all(stage.ancestors().nth(3).unwrap());
    }

    // daemon-reload addresses a running manager. Offline it can only
    // fail, and the manager of the eventual first boot reads the unit
    // files fresh anyway.
    #[test]
    fn prebake_does_not_dispatch_online_only_rules() {
        let stage = stage_dir("onlineonly");
        std::fs::create_dir_all(stage.join("usr")).unwrap();
        for name in ONLINE_ONLY {
            let mut rule = stage_rule(vec![], vec![]);
            rule.name = (*name).to_string();
            let mut prebake = open(RunMode::Prebake, &stage);
            let out = prebake.run(&[&rule]);
            // Reported, not dropped -- the outcome says it was considered
            // and deliberately not run, which a missing entry cannot.
            assert_eq!(out.len(), 1, "{name} should still report");
            assert_eq!(
                out[0].status,
                ExecStatus::Skipped("online-only rule, not run offline".into()),
                "{name} should not fire offline"
            );
            assert_eq!(out[0].argv, vec!["/usr/bin/true".to_string()], "{name}");
        }

        // An Online runner at an alternate root is confined too, against a
        // tree with no live manager to talk to.
        for name in ONLINE_ONLY {
            let mut rule = stage_rule(vec![], vec![]);
            rule.name = (*name).to_string();
            let out = open(RunMode::Online, &stage).run(&[&rule]);
            assert_eq!(
                out[0].status,
                ExecStatus::Skipped("online-only rule, not run offline".into()),
                "{name} should not fire at an alternate root"
            );
        }

        // The same rule still runs where the live state it addresses exists.
        // Checked on daemon-reload: the parameterized members of the set fire
        // zero times through the `run` shorthand by design, whatever the mode.
        let mut rule = stage_rule(vec![], vec![]);
        rule.name = "systemctl-daemon-reload".to_string();
        let mut online = open(RunMode::Online, Path::new("/"));
        let out = online.run(&[&rule]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, ExecStatus::Success);
        let _ = std::fs::remove_dir_all(&stage);
    }

    fn dm_stage(tag: &str) -> PathBuf {
        let stage = stage_dir(tag);
        let units = stage.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&units).unwrap();
        for dm in ["gdm", "lightdm", "sddm"] {
            std::fs::write(
                units.join(format!("{dm}.service")),
                "[Service]\nExecStart=/x\n[Install]\nAlias=display-manager.service\n",
            )
            .unwrap();
        }
        std::fs::write(units.join("sshd.service"), "[Install]\nWantedBy=multi-user.target\n").unwrap();
        std::fs::create_dir_all(stage.join("etc/systemd/system")).unwrap();
        stage
    }

    fn preset(stage: &Path, units: &[&str]) -> Vec<TriggerResult> {
        let ruleset = triggers_core::default_ruleset();
        let rule = ruleset.iter().find(|r| r.name == "systemctl-preset").unwrap();
        let changed: Vec<PathBuf> = units
            .iter()
            .map(|u| PathBuf::from(format!("/usr/lib/systemd/system/{u}")))
            .collect();
        open(RunMode::Prebake, stage).run_with_changes(&[rule], &changed)
    }

    fn summary(out: &[TriggerResult]) -> Vec<(String, String)> {
        out.iter()
            .map(|r| {
                let detail = match &r.status {
                    ExecStatus::Skipped(why) if r.rule_name != "systemctl-preset" => why.clone(),
                    _ => r.argv[3..].join(" "),
                };
                (r.rule_name.clone(), detail)
            })
            .collect()
    }

    // The stage has no systemctl, so the call itself skips; its argv is
    // what would have run.
    #[test]
    fn a_unit_whose_alias_another_unit_holds_is_left_out_and_reported() {
        let stage = dm_stage("alias-held");
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/gdm.service",
            stage.join("etc/systemd/system/display-manager.service"),
        )
        .unwrap();
        assert_eq!(
            summary(&preset(&stage, &["sddm.service", "sshd.service"])),
            vec![
                (
                    "systemctl-preset(sddm.service)".to_string(),
                    "display-manager.service is held by gdm.service; sddm.service left as it is".to_string()
                ),
                ("systemctl-preset".to_string(), "sshd.service".to_string()),
            ]
        );
        // The holder itself is presented as usual: the slot is its own.
        assert_eq!(
            summary(&preset(&stage, &["gdm.service"])),
            vec![("systemctl-preset".to_string(), "gdm.service".to_string())]
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn units_tying_for_a_free_alias_go_to_the_first_by_name() {
        let stage = dm_stage("alias-tie");
        let out = preset(&stage, &["sddm.service", "lightdm.service", "gdm.service"]);
        assert_eq!(
            summary(&out),
            vec![
                (
                    "systemctl-preset(lightdm.service)".to_string(),
                    "display-manager.service is held by gdm.service; lightdm.service left as it is".to_string()
                ),
                (
                    "systemctl-preset(sddm.service)".to_string(),
                    "display-manager.service is held by gdm.service; sddm.service left as it is".to_string()
                ),
                ("systemctl-preset".to_string(), "gdm.service".to_string()),
            ]
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn a_masked_or_file_held_alias_holds_and_an_all_held_batch_never_runs() {
        let stage = dm_stage("alias-mask");
        let slot = stage.join("etc/systemd/system/display-manager.service");
        std::os::unix::fs::symlink("/dev/null", &slot).unwrap();
        assert_eq!(
            summary(&preset(&stage, &["sddm.service"])),
            vec![(
                "systemctl-preset(sddm.service)".to_string(),
                "display-manager.service is held by a mask; sddm.service left as it is".to_string()
            )]
        );
        std::fs::remove_file(&slot).unwrap();
        std::fs::write(&slot, "").unwrap();
        assert_eq!(
            summary(&preset(&stage, &["sddm.service"]))[0].1,
            "display-manager.service is held by a file at /etc/systemd/system/display-manager.service; \
             sddm.service left as it is"
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    // sysusers is the deliberate exception: prebaking accounts into the
    // image's /etc/passwd is exactly the point, so it must NOT be online-only.
    #[test]
    fn sysusers_is_dispatched_offline_so_images_ship_with_their_accounts() {
        assert!(!ONLINE_ONLY.contains(&"systemd-sysusers"));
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
    fn a_prebake_spec_carries_the_given_source_date_epoch_and_nothing_else() {
        let stage = stage_dir("sde-prebake");
        let rule = stage_rule(vec![], vec![]);
        let bare = open(RunMode::Prebake, &stage).build_spec(&rule).unwrap();
        assert!(bare.env.is_empty(), "{:?}", bare.env);
        let dated = open(RunMode::Prebake, &stage)
            .with_source_date_epoch(1_767_225_600)
            .build_spec(&rule)
            .unwrap();
        assert_eq!(
            dated.env,
            vec![("SOURCE_DATE_EPOCH".to_string(), "1767225600".to_string())]
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    // An Online runner at an alternate root is sandboxed too; it is still a
    // live install and keeps the clock.
    #[test]
    fn an_online_spec_never_carries_a_source_date_epoch() {
        let stage = stage_dir("sde-online");
        let rule = stage_rule(vec![], vec![]);
        let spec = open(RunMode::Online, &stage)
            .with_source_date_epoch(1_767_225_600)
            .build_spec(&rule)
            .unwrap();
        assert!(spec.env.is_empty(), "{:?}", spec.env);
        let _ = std::fs::remove_dir_all(&stage);
    }

    fn mtime(p: &Path) -> std::time::SystemTime {
        std::fs::symlink_metadata(p).unwrap().modified().unwrap()
    }

    fn pinned() -> std::time::SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(STAGED_EPOCH_SECS)
    }

    #[test]
    fn pin_mtimes_pins_the_tree_and_the_links_themselves() {
        let stage = stage_dir("pintree");
        let d = stage.join("usr/share/fonts");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("sub/a.ttf"), b"a").unwrap();
        std::os::unix::fs::symlink("sub/a.ttf", d.join("rel")).unwrap();

        pin_mtimes(&d, STAGED_EPOCH_SECS);

        for p in [d.clone(), d.join("sub"), d.join("sub/a.ttf"), d.join("rel")] {
            assert_eq!(mtime(&p), pinned(), "{}", p.display());
        }
        let _ = std::fs::remove_dir_all(&stage);
    }

    // An absolute link resolves against the host in the parent: following
    // one re-dated the host's /usr/bin/ntfs-3g through mount.ntfs-3g.
    #[test]
    fn pin_mtimes_never_reaches_through_a_link_out_of_the_stage() {
        let stage = stage_dir("pinescape");
        let outside = stage_dir("pinescape-host");
        std::fs::create_dir_all(outside.join("dir")).unwrap();
        std::fs::write(outside.join("file"), b"host").unwrap();
        std::fs::write(outside.join("dir/inner"), b"host").unwrap();
        let before = [
            mtime(&outside.join("file")),
            mtime(&outside.join("dir")),
            mtime(&outside.join("dir/inner")),
        ];

        let d = stage.join("usr/share");
        std::fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink(outside.join("file"), d.join("to-file")).unwrap();
        std::os::unix::fs::symlink(outside.join("dir"), d.join("to-dir")).unwrap();
        pin_mtimes(&d, STAGED_EPOCH_SECS);

        let after = [
            mtime(&outside.join("file")),
            mtime(&outside.join("dir")),
            mtime(&outside.join("dir/inner")),
        ];
        assert_eq!(before, after, "host-side times were rewritten");
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&outside);
    }

    // One bad entry used to abort the walk, leaving an arbitrary read_dir
    // prefix pinned; a loop re-walked until ELOOP; a FIFO blocked on open.
    #[test]
    fn pin_mtimes_survives_dangling_links_loops_and_fifos() {
        let stage = stage_dir("pinodd");
        let d = stage.join("usr/share/x");
        std::fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", d.join("dangling")).unwrap();
        std::os::unix::fs::symlink(".", d.join("loop")).unwrap();
        let fifo = std::process::Command::new("mkfifo")
            .arg(d.join("fifo"))
            .status()
            .is_ok_and(|s| s.success());
        for n in 0..8 {
            std::fs::write(d.join(format!("f{n}")), b"x").unwrap();
        }

        pin_mtimes(&d, STAGED_EPOCH_SECS);

        for n in 0..8 {
            assert_eq!(mtime(&d.join(format!("f{n}"))), pinned());
        }
        if fifo {
            assert_eq!(mtime(&d.join("fifo")), pinned());
        }
        let _ = std::fs::remove_dir_all(&stage);
    }

    // The pinning loop used to join read paths by hand, skipping both the
    // `..` guard and the stage-anchored link resolution.
    #[test]
    fn pinning_starts_only_from_paths_inside_the_view() {
        let stage = stage_dir("pinstart");
        let outside = stage_dir("pinstart-host");
        let above = format!("pinstart-above-{}", std::process::id());
        let above_path = stage.parent().unwrap().join(&above);
        std::fs::write(&above_path, b"x").unwrap();
        std::fs::write(outside.join("font"), b"x").unwrap();
        std::fs::create_dir_all(stage.join("usr/share")).unwrap();
        std::os::unix::fs::symlink(&outside, stage.join("usr/share/fonts")).unwrap();
        let before = (mtime(&above_path), mtime(&outside.join("font")));

        let rule = stage_rule(
            vec![format!("/usr/../../{above}"), "/usr/share/fonts".into()],
            vec![],
        );
        open(RunMode::Prebake, &stage).run(&[&rule]);

        assert_eq!(before, (mtime(&above_path), mtime(&outside.join("font"))));

        std::fs::remove_file(stage.join("usr/share/fonts")).unwrap();
        std::fs::create_dir_all(stage.join("usr/share/fonts")).unwrap();
        std::fs::write(stage.join("usr/share/fonts/a.ttf"), b"x").unwrap();
        open(RunMode::Prebake, &stage).run(&[&rule]);
        assert_eq!(mtime(&stage.join("usr/share/fonts/a.ttf")), pinned());
        let _ = std::fs::remove_file(&above_path);
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn overlapping_read_paths_are_pinned_once_and_fully() {
        let stage = stage_dir("pinoverlap");
        std::fs::create_dir_all(stage.join("usr/share/fonts/sub")).unwrap();
        std::fs::write(stage.join("usr/share/fonts/sub/a.ttf"), b"x").unwrap();
        std::fs::write(stage.join("usr/lib.so"), b"x").unwrap();
        let fonts = stage_rule(vec!["/usr/share/fonts".into()], vec![]);
        let ldconfig = stage_rule(vec!["/usr".into()], vec![]);
        let mut online_only = stage_rule(vec!["/usr/share/fonts".into()], vec![]);
        online_only.name = ONLINE_ONLY[0].to_string();
        open(RunMode::Prebake, &stage).run(&[&fonts, &ldconfig, &online_only]);
        assert_eq!(mtime(&stage.join("usr/share/fonts/sub/a.ttf")), pinned());
        assert_eq!(mtime(&stage.join("usr/lib.so")), pinned());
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
    fn build_command_appends_derived_path_extras() {
        let rule = cmd_rule("install-info", "/usr/bin/install-info", &[]);
        let inv = ParamInvocation {
            extra_args: vec![
                ExtraArg::Path(PathBuf::from("/usr/share/info/foo.info")),
                ExtraArg::Path(PathBuf::from("/usr/share/info/dir")),
            ],
        };

        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner.build_command(&rule, &inv).unwrap();
        assert_eq!(cmd.program, PathBuf::from("/usr/bin/install-info"));
        assert_eq!(
            cmd.args,
            vec![
                "/usr/share/info/foo.info".to_string(),
                "/usr/share/info/dir".to_string(),
            ]
        );
    }

    #[test]
    fn build_command_preserves_static_args_then_appends_literals() {
        let rule = cmd_rule("semodule", "/usr/sbin/semodule", &["-i"]);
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

    // update-mime-database and glib-compile-schemas bake a path into their
    // args; under the bind it already names the staged one.
    #[test]
    fn prebake_leaves_a_path_baked_into_static_args_alone() {
        let rule = cmd_rule("update-mime-database", "/usr/bin/update-mime-database", &["/usr/share/mime"]);
        let inv = no_extras();
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner.build_command(&rule, &inv).unwrap();
        assert_eq!(cmd.program, PathBuf::from("/usr/bin/update-mime-database"));
        assert_eq!(cmd.args, vec!["/usr/share/mime".to_string()]);
    }

    #[test]
    fn online_mode_leaves_a_static_path_arg_alone() {
        let rule = cmd_rule("glib-compile-schemas", "/usr/bin/glib-compile-schemas", &["/usr/share/glib-2.0/schemas"]);
        let runner = open(RunMode::Online, Path::new("/"));
        let cmd = runner
            .build_command(
                &rule,
                &no_extras(),
            )
            .unwrap();
        assert_eq!(cmd.args, vec!["/usr/share/glib-2.0/schemas".to_string()]);
    }

    // Flags and subcommands pass through verbatim.
    #[test]
    fn static_args_that_are_not_paths_pass_through_untouched() {
        let rule = cmd_rule("systemctl-preset", "/usr/bin/systemctl", &["preset-all", "--preset-mode=enable-only", "-q"]);
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner
            .build_command(
                &rule,
                &no_extras(),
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
        let rule = cmd_rule("evil", "/usr/bin/tool", &["/usr/../../etc/shadow"]);
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let err = runner
            .build_command(
                &rule,
                &no_extras(),
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::PathEscape(_)), "got {err:?}");
    }

    // Every default rule must survive Prebake byte-identical, and every
    // path it names must land inside the bound view -- a rule pointing
    // anywhere else would reach the host mid-composition.
    #[test]
    fn the_whole_default_ruleset_validates_inside_the_bound_view() {
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let inv = no_extras();
        let mut path_args = 0;
        for rule in triggers_core::default_ruleset() {
            let cmd = runner
                .build_command(&rule, &inv)
                .unwrap_or_else(|e| panic!("{}: {e}", rule.name));
            assert_eq!(cmd.program, PathBuf::from(&rule.command.program), "{}", rule.name);
            assert_eq!(cmd.args, rule.command.args, "{}", rule.name);
            path_args += rule.command.args.iter().filter(|a| a.starts_with('/')).count();

            for p in rule
                .sandbox
                .read_paths
                .iter()
                .chain(rule.sandbox.write_paths.iter())
            {
                runner
                    .canonical(p)
                    .unwrap_or_else(|e| panic!("{} declares {p}: {e}", rule.name));
            }
        }
        assert_eq!(path_args, 2, "update-mime-database and glib-compile-schemas");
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
