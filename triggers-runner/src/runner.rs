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
//! Paths are **not** re-rooted. A confined run presents the staged tree
//! as `/` via `pkg_sandbox`'s sysroot bind (`usr`, `etc`, `var` from the
//! stage, mounted over the corresponding host paths in the child's own
//! mount namespace), so `/etc/ld.so.cache` already *is* the staged one.
//! That is the only arrangement that works for a tool computing its own
//! output path: ldconfig, depmod, mandb and fc-cache never take the
//! target as an argument, so no amount of argument rewriting redirects
//! them (see docs/design/triggers.md).
//!
//! Two consequences the code has to respect:
//!
//! - Only the bound subtrees come from the stage. The rest of the
//!   child's `/` is still the host's, so a rule naming `/tmp` or
//!   `/root` would reach *outside* the tree being composed. `canonical`
//!   rejects those as `ExecError::PathEscape` -- the confinement
//!   boundary, replacing the old re-root guard.
//! - The parent lives outside that namespace, so anything *it* checks
//!   (does the program exist, create a write target's directory) has to
//!   go through `staged`, which joins the canonical path under `root`.
//!
//! If the tree cannot be presented as `/` -- no `usr/` to bind -- the
//! run is refused (`ExecError::SysrootIncomplete`) rather than allowed
//! to fall through to the host, whose caches it would then rewrite.
//!
//! Sandbox FS rules (confined only): `read_paths` map to `FsAccess::RO`,
//! `write_paths` to `FsAccess::RW` on the *containing directory*. A
//! baseline of `/usr` RX and `/etc/ld.so.cache` RO is added so
//! dynamically-linked trigger binaries can actually exec; without this
//! every trigger would be denied at landlock load. If a rule explicitly
//! lists one of these baseline paths in its write set, the access mode
//! is upgraded rather than duplicated -- `pkg_sandbox::SandboxSpec::validate`
//! rejects duplicate `fs_allow` paths.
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

/// Subdirectories of the staged tree bound into the child's view. A
/// declared rule path must live under one of these: everything else in
/// the child's `/` is still the host's, so a rule naming `/tmp` or
/// `/root` would reach the host rather than the tree being composed.
///
/// `run` carries no rule paths but must be bound anyway, because its
/// *absence* is what tells a tool the tree has never booted.
/// `sd_booted(3)` is `access("/run/systemd/system")`, so with the host's
/// `/run` showing through, `systemctl` on a staged tree concluded a
/// manager was running: it refused offline file-only mode and reached
/// for the host's live `/run/systemd/private` instead -- wrong answer
/// and a hole in the confinement boundary. The staged `/run` is empty,
/// which is the truth about a tree that has never booted.
const SYSROOT_BINDS: &[&str] = &["usr", "etc", "var", "run"];

/// Rules that only mean anything against a live service manager or a live
/// machine, and so are not dispatched in `Prebake`. `systemctl daemon-reload`
/// tells a running manager to re-read its unit files; a tree that has never
/// booted has no manager, and the manager of the eventual boot reads them
/// fresh anyway. `systemd-tmpfiles` lines reference `/dev`, `/run` and device
/// nodes, which do not mean in a staged tree what they mean on a running
/// system (see docs/design/triggers.md). A composition seeds its own boot
/// menu with `boot-manager update --offline` before the image is sealed, so
/// `boot-manager-update` has nothing to do offline either.
/// `systemd-sysusers` is deliberately NOT here: prebaking accounts into the
/// image's `/etc/passwd` is the point.
const ONLINE_ONLY: &[&str] = &[
    "systemctl-daemon-reload",
    "systemctl-daemon-reexec",
    "systemd-tmpfiles",
    "boot-manager-update",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Online,
    Prebake,
}

/// What a staged tree's trigger inputs are dated.
///
/// 1 rather than 0: a zero mtime reads as "unset" to enough tools to be worth
/// avoiding, and nothing here needs a FAT-representable date -- these paths
/// live on the root filesystem, not on an ESP.
const STAGED_EPOCH_SECS: u64 = 1;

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
    /// A rule or derived `ExtraArg::Path` named a path outside the
    /// bound view -- not absolute, containing `..`, or not under one of
    /// `SYSROOT_BINDS`. Only those subtrees come from the staged tree;
    /// the rest of the child's `/` is the host's, so such a rule fires
    /// zero times rather than reaching outside the tree being composed.
    /// The wrapped string is the offending raw path, for diagnostics.
    PathEscape(String),
    /// Confined dispatch was asked for, but a `SYSROOT_BINDS` entry of the
    /// tree at `root` is missing (`usr`) or is not a real directory. The
    /// child would then see the host's copy, or wherever a symlink points,
    /// and a trigger would regenerate the *host's* caches.
    /// docs/design/triggers.md requires erroring loudly here. The wrapped
    /// string is the offending subtree.
    SysrootIncomplete(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Spawn(s) => write!(f, "sandbox spawn failed: {s}"),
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
    /// The argv that actually ran, program first, including the arguments
    /// the resolver derived for a parameterized rule. Reporting the rule's
    /// static command instead hides exactly the part a reader needs --
    /// whether `depmod` got a kernel version, which configs `systemd-sysusers`
    /// was handed. Falls back to the static command when the run never got
    /// as far as building one.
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
    }
}

impl Runner {
    /// `run_with_changes` with no changed paths. A parameterized rule that
    /// needs a per-match argument (gtk-update-icon-cache, semodule,
    /// install-info, systemctl-preset, ...) then has nothing to act on and
    /// yields one `Skipped` result instead of running; pass the changed
    /// paths to `run_with_changes` to dispatch it.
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
        // Against a staged tree this is a reproducible build step, and some
        // tools record the mtime of what they read: fc-cache stores the
        // scanned font directory's mtime in the cache so it can tell when the
        // cache is stale. The tree is written fresh by every compose, so that
        // mtime is `now` and two composes of one closure differ -- measured on
        // live-usb 2026-09-21, where five fontconfig caches differed by
        // exactly the four bytes holding it. Pinning the inputs first makes
        // the output a function of the content.
        //
        // Not done against `/`: there the mtimes are the live system's and
        // are not ours to rewrite.
        if self.root != Path::new("/") {
            for rule in affected {
                for r in &rule.sandbox.read_paths {
                    // Best effort by design: a path this tree does not carry,
                    // or one that escapes it, is left to the dispatch below.
                    if let Ok((p, true)) = self.canonical(r).and_then(|c| self.resolve(&c)) {
                        pin_mtimes(&self.staged(&p), STAGED_EPOCH_SECS);
                    }
                }
            }
        }
        for rule in affected {
            let start = Instant::now();
            // Every rule handed in gets exactly one outcome unless it fans
            // out, including the ones that do not run. Dropping a rule
            // silently made the report unreconcilable: the caller announces
            // how many rules it selected, and a run of 17 that printed 16
            // outcomes gave a reader no way to tell which two were considered
            // and no way to tell it had happened at all.
            if self.mode == RunMode::Prebake && ONLINE_ONLY.contains(&rule.name.as_str()) {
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
                None if present.len() < matched.len() => {
                    resolver::derive(&rule.name, &matched, &self.root).map(|_| Vec::new())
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
            Err(e) => return escape_result(name, static_argv(rule), e, start),
        };
        let argv = {
            let mut v = Vec::with_capacity(1 + cmd.args.len());
            v.push(cmd.program.display().to_string());
            v.extend(cmd.args.iter().cloned());
            v
        };
        let installed = match self.resolve(&cmd.program) {
            Ok((_, exists)) => exists,
            Err(e) => return escape_result(name, argv, e, start),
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
                Err(e) => return escape_result(name, argv, e, start),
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
            // Both are in the child's post-bind view, where the staged
            // tree IS the root -- so `/`, not the host-side stage path.
            working_dir: PathBuf::from("/"),
            env: Vec::new(),
            timeout: rule.timeout,
            hostname: None,
            sysroot: Some(self.root.clone()),
            // var carries the cache targets: /var/cache/man,
            // /var/cache/fontconfig, /var/lib/texmf, the CA store.
            sysroot_binds: Some(SYSROOT_BINDS.iter().map(|s| s.to_string()).collect()),
            work_dir: None,
            // No work_dir, so no pivot and no scratch to place.
            scratch_base: None,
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
        let (resolved, exists) = self.resolve(&self.canonical(path)?)?;
        if exists {
            push_or_upgrade(fs, resolved, access);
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
    /// (`/usr/share/mime`, `/var/cache/man`) is granted directly; an
    /// absent one cannot be told apart from a file, so its parent is
    /// granted and landlock's recursion covers whatever the tool creates
    /// beneath.
    ///
    /// Creating the directory is the runner's business rather than the
    /// composer's: a trigger that fires is about to write there, and in
    /// prebake the directory has to exist in the staged tree for the
    /// generated cache to ship at all. A creation failure is left to
    /// surface as the tool's own error rather than pre-empting it.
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
        // `resolve` left no symlink in the part that exists and the rest
        // does not exist yet, so this creates inside the stage only.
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
                    args.push(self.canonical_path(p)?.to_string_lossy().into_owned())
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

    /// Refuse to dispatch when the tree at `root` cannot actually be
    /// presented as `/`.
    ///
    /// `pkg_sandbox` skips a bind whose source is missing, and a source
    /// that is a symlink binds wherever it points on the host. Either way
    /// the child sees a host subtree and a trigger rewrites the host's
    /// caches -- a missing `run/` let systemctl reach the host manager.
    /// An absent `etc`, `var` or `run` is created empty, which is the
    /// truth about a tree that has never booted; an absent `usr` means
    /// this is not a staged tree at all.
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
        let mut links = 0;
        let mut exists = true;
        while let Some(step) = pending.pop() {
            let Some(name) = step else {
                resolved.pop();
                continue;
            };
            let next = resolved.join(name);
            let md = exists
                .then(|| std::fs::symlink_metadata(self.staged(&next)).ok())
                .flatten();
            let Some(md) = md else {
                exists = false;
                resolved = next;
                continue;
            };
            if !md.file_type().is_symlink() {
                resolved = next;
                continue;
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(escape());
            }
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

    /// Validate a rule path for the child's view and return it
    /// unchanged.
    ///
    /// Paths are *not* re-rooted any more: the staged tree is bound over
    /// `/usr`, `/etc` and `/var`, so `/etc/ld.so.cache` already means the
    /// staged one. What the boundary needs instead is a check that the
    /// path lands in a bound subtree at all -- outside those three, the
    /// child still sees the host.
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

    fn canonical_path(&self, p: &Path) -> Result<PathBuf, ExecError> {
        self.canonical(&p.to_string_lossy())
    }

    /// Validate a static `command.args` entry that names an FHS path.
    ///
    /// A leading `/` is the whole test. Every other arg in the default
    /// ruleset is a flag or subcommand (`-a`, `update`, `daemon-reload`,
    /// `--preset-mode=enable-only`), none of which start with one. Unlike
    /// the re-rooting this replaced, the path passes through byte-identical
    /// -- inside the bound view `/usr/share/mime` is already the staged
    /// one -- so the check is a guard, not a rewrite.
    fn canonical_arg(&self, arg: &str) -> Result<String, ExecError> {
        if !arg.starts_with('/') {
            return Ok(arg.to_string());
        }
        Ok(self.canonical(arg)?.to_string_lossy().into_owned())
    }

    /// The host-side path of a canonical one: where the *parent* looks to
    /// see what the child will see. Only the parent needs this -- to stat
    /// a program before dispatch, or to create a write target's directory
    /// -- since the parent is outside the mount namespace.
    pub(crate) fn staged(&self, canonical: &Path) -> PathBuf {
        staged(&self.root, canonical)
    }
}

pub(crate) fn staged(root: &Path, canonical: &Path) -> PathBuf {
    match canonical.strip_prefix("/") {
        Ok(rel) if !rel.as_os_str().is_empty() => root.join(rel),
        _ => root.to_path_buf(),
    }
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

fn escape_result(name: String, argv: Vec<String>, e: ExecError, start: Instant) -> TriggerResult {
    result(name, argv, ExecStatus::Error(e), start)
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

/// The rule's command as written in the ruleset, with none of the resolver's
/// per-match arguments. Used for outcomes recorded without building a real
/// command -- a rule that never dispatched, or one that failed while
/// canonicalizing its own arguments.
fn static_argv(rule: &TriggerRule) -> Vec<String> {
    let mut v = Vec::with_capacity(1 + rule.command.args.len());
    v.push(rule.command.program.clone());
    v.extend(rule.command.args.iter().cloned());
    v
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

    // Paths are no longer re-rooted: the staged tree is bound over
    // /usr, /etc and /var, so a canonical FHS path already means the
    // staged one in the child's view. It passes through byte-identical
    // in both modes.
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

    // The new boundary. Only usr, etc and var come from the staged tree;
    // everything else in the child's `/` is still the host's, so a rule
    // naming one of those would reach outside the tree being composed.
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
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "install-info".to_string(),
            watch: vec![PathPattern::new("/usr/share/info/**")],
            command: Command::new("/usr/bin/install-info", vec![]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
            priority: Default::default(),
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
            "path is outside the sandboxed view: /usr/../etc"
        );
        assert_eq!(
            ExecError::SysrootIncomplete("/stage/usr".to_string()).to_string(),
            "staged tree cannot be presented as /: /stage/usr"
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
            priority: Default::default(),
        }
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
        let stage = std::env::temp_dir().join("triggers-runner-bindorder/var/tmp/stage");
        for sub in SYSROOT_BINDS {
            std::fs::create_dir_all(stage.join(sub)).unwrap();
        }
        let runner = open(RunMode::Prebake, &stage);
        let spec = runner.build_spec(&stage_rule(vec![], vec![])).unwrap();
        assert_eq!(spec.sysroot_binds.unwrap(), SYSROOT_BINDS.to_vec());
        let _ = std::fs::remove_dir_all(stage.parent().unwrap().parent().unwrap());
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
            assert!(
                matches!(out[0].status, ExecStatus::Skipped(_)),
                "{name} should not fire offline"
            );
            assert!(out[0].stdout.is_empty(), "{name} must not have executed");
        }

        // The same rule still runs where the live state it addresses exists.
        // Checked on daemon-reload: the parameterized members of the set fire
        // zero times through the `run` shorthand by design, whatever the mode.
        let mut rule = stage_rule(vec![], vec![]);
        rule.name = "systemctl-daemon-reload".to_string();
        let mut online = open(RunMode::Online, Path::new("/"));
        assert_eq!(online.run(&[&rule]).len(), 1);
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
        let _ = std::fs::remove_file(&above_path);
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&outside);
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
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "install-info".to_string(),
            watch: vec![PathPattern::new("/usr/share/info/**")],
            command: Command::new("/usr/bin/install-info", vec![]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
            priority: Default::default(),
        };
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
        use std::time::Duration;
        use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

        let rule = TriggerRule {
            name: "semodule".to_string(),
            watch: vec![PathPattern::new("/usr/share/selinux/packages/*.pp")],
            command: Command::new("/usr/sbin/semodule", vec!["-i".to_string()]),
            timeout: Duration::from_secs(5),
            sandbox: SandboxSpec::default(),
            priority: Default::default(),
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

    // Two default rules bake an FHS path into command.args
    // (update-mime-database, glib-compile-schemas). Under the bind that
    // path is already the staged one, so it passes through untouched --
    // the re-rooting this replaced would now point outside the view.
    #[test]
    fn prebake_leaves_a_path_baked_into_static_args_alone() {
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
            priority: Default::default(),
        };
        let inv = ParamInvocation {
            extra_args: Vec::new(),
        };
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let cmd = runner.build_command(&rule, &inv).unwrap();
        assert_eq!(cmd.program, PathBuf::from("/usr/bin/update-mime-database"));
        assert_eq!(cmd.args, vec!["/usr/share/mime".to_string()]);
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
            priority: Default::default(),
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
            priority: Default::default(),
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
            priority: Default::default(),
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

    // Every default rule must survive Prebake byte-identical, and every
    // path it names must land inside the bound view -- a rule pointing
    // anywhere else would reach the host mid-composition.
    #[test]
    fn the_whole_default_ruleset_validates_inside_the_bound_view() {
        let runner = open(RunMode::Prebake, Path::new("/stage"));
        let inv = ParamInvocation {
            extra_args: Vec::new(),
        };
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
