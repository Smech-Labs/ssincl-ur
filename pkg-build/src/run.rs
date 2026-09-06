use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkg_sandbox::{
    Command, FsAccess, FsRule, NetMode, SandboxSpec, SeccompDenyAction, SyscallProfile,
    spawn_command_streaming,
};

use crate::canonical::{SOURCE_DATE_EPOCH, canonical_base_env, env_hash, merge_env};
use crate::error::Error;
use crate::output::{BuildOutput, CheckRun, EnvHash};
use crate::plan::{BuildPlan, CheckPlan, LuaScript, Phase};
use crate::staging::walk_staging;
use crate::strip::{DebugsrcRequest, StripPolicy, apply_build_ids, strip_staging};
use crate::uid::{current_user_identity, current_user_to_root};

/// Default per-phase wall-clock cap. The pkg-sandbox launcher
/// SIGKILLs the child when the timer expires. Sized to fit a
/// serial (no `-j`) build of a typical stage1 recipe. Recipes
/// whose build phase legitimately runs longer (gcc's full
/// 3-stage bootstrap, which compares stage2 vs stage3 serially
/// and blows well past this default) raise it via the
/// `[build] timeout_secs` override, threaded in by the caller
/// through `run_with_timeout`. A future increment lights up
/// `-jN` for the build phase once we have a reproducibility
/// regression suite that catches parallel-make non-determinism;
/// the default can then drop back to ~30 minutes.
const PHASE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

const LUA_MEMORY_CAP_BYTES: usize = 64 * 1024 * 1024;
const LUA_INSTRUCTION_CAP: u64 = 100_000_000;

pub fn run(plan: BuildPlan, staging: &Path) -> Result<BuildOutput, Error> {
    run_with_timeout(plan, staging, None)
}

/// Like [`run`], but with an optional per-phase wall-clock cap.
///
/// `phase_timeout` of `None` uses [`PHASE_TIMEOUT`]; `Some(d)`
/// overrides it for every phase of this plan. The caller resolves
/// this from a recipe's `[build] timeout_secs` override -- pkg-build
/// itself has no notion of recipes. A zero duration is the caller's
/// responsibility to reject; we pass whatever we are handed through
/// to the sandbox spec verbatim.
pub fn run_with_timeout(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
) -> Result<BuildOutput, Error> {
    run_with_timeout_hostname(plan, staging, phase_timeout, None)
}

/// Like [`run_with_timeout`], but additionally sets a canonical hostname
/// in every phase's sandbox (see `SandboxSpec::hostname`). The caller
/// composes a per-package, host-invariant value (e.g. via
/// `canonical_build_hostname`) so anything the build embeds from
/// `uname(2)`/`gethostname(2)` is reproducible across machines.
pub fn run_with_timeout_hostname(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
    hostname: Option<String>,
) -> Result<BuildOutput, Error> {
    run_with_strip(plan, staging, phase_timeout, hostname, StripPolicy::Off)
}

/// Like [`run_with_timeout_hostname`], but with an explicit [`StripPolicy`].
///
/// Either `Separate` variant runs the strip pass between the install
/// phase and the staging walk: ELF binaries are stripped and their debug
/// data separated into `/usr/lib/debug` (see `docs/design/debuginfo.md`),
/// and the build-ids are stamped onto the emitted file entries. The
/// eu-strip separation runs inside the build sandbox against the
/// buildroot's toolchain. The variants differ only on a missing eu-strip:
/// `Separate` logs a soft warning and ships unstripped, `SeparateRequired`
/// returns `Error::StripToolUnavailable`. `StripPolicy::Off` (what the
/// other entry points pass) skips the pass entirely.
pub fn run_with_strip(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
    hostname: Option<String>,
    strip: StripPolicy,
) -> Result<BuildOutput, Error> {
    run_with_strip_cb(
        plan,
        staging,
        phase_timeout,
        hostname,
        strip,
        SeccompDenyAction::Fatal,
        None,
        None,
        None,
        None,
    )
}

/// Boundary handed to a phase-progress callback: `Start` fires just
/// before a configure/build/install phase launches, `End` just after it
/// exits zero. A failing phase fires `Start` but never `End`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseBoundary {
    Start,
    End,
}

/// Like [`run_with_strip`], but invokes `on_phase` around each
/// command phase so a caller can surface fine-grained progress. The
/// phase name is the same `&str` [`Phase::name`] returns
/// (configure/build/install/check). Lua phases are not reported.
///
/// `fs_root`: landlock RW grant root, independent of `plan.source_tree`
/// (which stays the probe's own cwd/build-root view -- e.g. narrowed to
/// a `[build] subdir` member). `None` falls back to `plan.source_tree`,
/// preserving today's behavior for every caller that doesn't need a
/// wider grant. Exists because a `[build] subdir` recipe's build system
/// can legitimately need to write into a SIBLING directory outside its
/// own subdir (perf's tools/perf builds against shared tools/build/
/// kbuild infrastructure one level up) -- docs/design/recipes.md's own
/// description of `[build] subdir` ("the sandbox mount... stay anchored
/// at the source root") already promises this; only the landlock grant
/// had drifted narrower than the mount. See docs/design/recipes.md.
#[allow(clippy::too_many_arguments)]
pub fn run_with_strip_cb(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
    hostname: Option<String>,
    strip: StripPolicy,
    seccomp: SeccompDenyAction,
    debugsrc: Option<DebugsrcRequest>,
    on_phase: Option<&dyn Fn(&str, PhaseBoundary)>,
    fs_root: Option<&Path>,
    scratch_base: Option<&Path>,
) -> Result<BuildOutput, Error> {
    let phase_timeout = phase_timeout.unwrap_or(PHASE_TIMEOUT);
    plan.validate()?;
    if !staging.is_absolute() {
        return Err(Error::StagingNotAbsolute(staging.to_path_buf()));
    }
    if !plan.env.iter().any(|(k, _)| k == SOURCE_DATE_EPOCH) {
        return Err(Error::MissingSourceDateEpoch);
    }
    check_staging_empty(staging)?;

    let base = canonical_base_env();
    let combined = merge_env(&base, &plan.env);
    let env_h = EnvHash(env_hash(&combined));

    let mut log: Vec<u8> = Vec::new();
    for phase in &plan.phases {
        let cmd = match phase {
            Phase::Configure(c) | Phase::Build(c) | Phase::Check(c) | Phase::Install(c) => c,
            Phase::Lua(script) => {
                let banner = format!("=== phase: lua ({}) ===\n", script.name);
                tee_to_stderr(&mut log, banner.as_bytes());
                run_lua_phase(script)?;
                continue;
            }
        };
        // When work_dir is set, the sandbox pivots so the host
        // work_dir surfaces at /build. DESTDIR / working_dir /
        // landlock all need post-pivot paths; only walk_staging
        // and check_staging_empty (which run in the parent) use
        // the host path.
        let staging_in_sandbox = translate_to_in_sandbox(staging, plan.work_dir.as_deref());
        let phase_env = match phase {
            Phase::Install(_) => merge_env(
                &combined,
                &[("DESTDIR".into(), staging_in_sandbox.to_string_lossy().into_owned())],
            ),
            _ => combined.clone(),
        };
        let spec = phase_spec(
            phase,
            plan.net,
            &plan.source_tree,
            fs_root.unwrap_or(&plan.source_tree),
            &staging_in_sandbox,
            phase_env,
            plan.sysroot.clone(),
            plan.work_dir.clone(),
            scratch_base.map(|p| p.to_path_buf()),
            phase_timeout,
            hostname.clone(),
            seccomp,
        )?;
        if let Some(cb) = on_phase {
            cb(phase.name(), PhaseBoundary::Start);
        }
        let banner = format!("=== phase: {} ===\n", phase.name());
        tee_to_stderr(&mut log, banner.as_bytes());
        let trace_start = log.len();
        write_phase_trace(&mut log, &spec.env, cmd);
        let _ = io::stderr().write_all(&log[trace_start..]);

        let stdout_capture = Arc::new(Mutex::new(Vec::new()));
        let stderr_capture = Arc::new(Mutex::new(Vec::new()));
        let status = spawn_command_streaming(
            spec,
            cmd.clone(),
            TeeSink(Arc::clone(&stdout_capture)),
            TeeSink(Arc::clone(&stderr_capture)),
        )
        .map_err(Error::SandboxLaunch)?;
        let stdout = unwrap_capture(stdout_capture);
        let stderr = unwrap_capture(stderr_capture);
        log.extend_from_slice(&stdout);
        log.extend_from_slice(&stderr);
        if !status.success() {
            return Err(Error::PhaseFailed {
                phase: phase.name(),
                status,
                log,
            });
        }
        if let Some(cb) = on_phase {
            cb(phase.name(), PhaseBoundary::End);
        }
    }

    // Translate captured uid/gid back to the install-phase
    // namespace's *inside* values. When the install phase ran
    // operator-as-namespace-root, files on the host appear with
    // operator's uid; pkg-meta needs to record them as inside-uid
    // 0 (root). For the rare case where /etc/subuid is unset and
    // current_user_to_root errors, we record raw inode uid/gid --
    // it'd be wrong but the build itself wouldn't have run the
    // install phase under multi-range either, so the file-set
    // captured here is identity-mapped anyway and uid translation
    // would be a no-op.
    // Strip runs after the last phase and before the walk: stripping
    // mutates binary content, so the per-file hashes the walk captures
    // must describe the stripped binaries that actually ship.
    let mut build_ids = std::collections::BTreeMap::new();
    if strip.is_on() {
        let staging_in_sandbox = translate_to_in_sandbox(staging, plan.work_dir.as_deref());
        let step = strip_staging(
            staging,
            &staging_in_sandbox,
            plan.sysroot.as_deref(),
            &combined,
            plan.work_dir.as_deref(),
            scratch_base,
            &plan.source_tree,
            phase_timeout,
            hostname.as_deref(),
            strip.requires_tool(),
            debugsrc.as_ref(),
        )?;
        for w in &step.warnings {
            tee_to_stderr(&mut log, format!("WARNING: {w}\n").as_bytes());
        }
        build_ids = step.build_ids;
    }

    let install_uid_map = current_user_to_root().ok();
    let mut files = walk_staging(staging, install_uid_map.as_ref())?;
    apply_build_ids(&mut files, &build_ids);

    Ok(BuildOutput {
        staging: staging.to_path_buf(),
        files,
        log,
        env_hash: env_h,
    })
}

/// Run a package's own test suite once against an already-built tree,
/// non-fatally.
///
/// Deliberately NOT part of [`run`]'s phase loop: that loop aborts on the
/// first non-zero phase exit, which is correct for configure/build/install
/// and wrong for a test suite. A failing, crashing, or timed-out suite here
/// yields a [`CheckRun`] with `success = false`, never an `Error` -- the
/// autobuilder runs this after the reproducibility gate and records the
/// result without blocking the build (see
/// `docs/design/package-testing.md`). The check inherits the same sandbox
/// posture as a `Phase::Check`: a private loopback and nothing beyond it,
/// operator (not root) uid, no write to staging. The only `Err` is a
/// sandbox-launch failure -- the suite never started.
pub fn run_check(
    plan: &CheckPlan,
    timeout: Option<Duration>,
    seccomp: SeccompDenyAction,
) -> Result<CheckRun, Error> {
    let timeout = timeout.unwrap_or(PHASE_TIMEOUT);
    let combined = merge_env(&canonical_base_env(), &plan.env);

    let phase = Phase::Check(plan.command.clone());
    // `staging` is unused for a Check phase (the check compiles/runs against
    // the source tree); pass the source tree as a placeholder -- fs_allow
    // dedups it against the source_tree rule rather than emitting a duplicate.
    let spec = phase_spec(
        &phase,
        plan.net,
        &plan.source_tree,
        &plan.source_tree,
        &plan.source_tree,
        combined,
        plan.sysroot.clone(),
        plan.work_dir.clone(),
        plan.scratch_base.clone(),
        timeout,
        plan.hostname.clone(),
        seccomp,
    )?;

    let mut trace: Vec<u8> = Vec::new();
    trace.extend_from_slice(b"=== phase: check (non-fatal) ===\n");
    write_phase_trace(&mut trace, &spec.env, &plan.command);
    let _ = io::stderr().write_all(&trace);

    let stdout_capture = Arc::new(Mutex::new(Vec::new()));
    let stderr_capture = Arc::new(Mutex::new(Vec::new()));
    let status = spawn_command_streaming(
        spec,
        plan.command.clone(),
        TeeSink(Arc::clone(&stdout_capture)),
        TeeSink(Arc::clone(&stderr_capture)),
    )
    .map_err(Error::SandboxLaunch)?;

    Ok(CheckRun {
        success: status.success(),
        code: status.code,
        signal: status.signal,
        timed_out: status.timed_out,
        stdout: unwrap_capture(stdout_capture),
        stderr: unwrap_capture(stderr_capture),
    })
}

/// Drainer sink: forwards each chunk to the worker's stderr (so dispatch-web's
/// live log tail sees bytes as the child emits them) while also accumulating
/// into a shared buffer that callers move into the in-memory log Vec after
/// the phase exits.
struct TeeSink(Arc<Mutex<Vec<u8>>>);

impl Write for TeeSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Live forward first so the worker log file grows as the child runs.
        // Errors writing to stderr are absorbed -- a broken stderr should not
        // poison the capture path.
        let _ = io::stderr().write_all(buf);
        self.0
            .lock()
            .map_err(|_| io::Error::other("pkg-build capture buffer poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stderr().flush();
        Ok(())
    }
}

fn unwrap_capture(arc: Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
    match Arc::try_unwrap(arc) {
        Ok(m) => m.into_inner().unwrap_or_default(),
        // Drainers already joined, so the only way another holder could exist
        // is if some other code cloned the Arc. We don't do that today; if
        // that ever changes, fall back to a clone of the locked contents.
        Err(arc) => arc.lock().map(|g| g.clone()).unwrap_or_default(),
    }
}

/// Append `bytes` to `log` AND write them live to the parent's stderr so the
/// worker subprocess captures them into its log file as they happen. Used for
/// phase banners that pkg-build itself emits (the in-sandbox child can't emit
/// them).
fn tee_to_stderr(log: &mut Vec<u8>, bytes: &[u8]) {
    let _ = io::stderr().write_all(bytes);
    log.extend_from_slice(bytes);
}

fn write_phase_trace(log: &mut Vec<u8>, env: &[(String, String)], cmd: &Command) {
    for (k, v) in env {
        log.extend_from_slice(b"+ ");
        log.extend_from_slice(k.as_bytes());
        log.extend_from_slice(b"=");
        log.extend_from_slice(shell_quote(v).as_bytes());
        log.push(b'\n');
    }
    log.extend_from_slice(b"+ ");
    log.extend_from_slice(shell_quote(&cmd.program.to_string_lossy()).as_bytes());
    for arg in &cmd.args {
        log.push(b' ');
        log.extend_from_slice(shell_quote(arg).as_bytes());
    }
    log.push(b'\n');
}

/// POSIX shell quote: if the input is empty or contains anything outside
/// a safe-bare character class, wrap it in single quotes (with `'\''`
/// for embedded apostrophes). Otherwise return it as-is. Matches the
/// shape of `bash -x` output closely enough for grep/copy-paste use.
fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    let safe = s.bytes().all(|b| {
        matches!(b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
            | b'_' | b'-' | b'.' | b'/' | b':' | b'+' | b',' | b'%' | b'@' | b'='
        )
    });
    if safe {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[allow(clippy::too_many_arguments)]
fn phase_spec(
    phase: &Phase,
    plan_net: NetMode,
    source_tree: &Path,
    fs_root: &Path,
    staging: &Path,
    env: Vec<(String, String)>,
    sysroot: Option<std::path::PathBuf>,
    work_dir: Option<std::path::PathBuf>,
    scratch_base: Option<std::path::PathBuf>,
    timeout: Duration,
    hostname: Option<String>,
    seccomp: SeccompDenyAction,
) -> Result<SandboxSpec, crate::Error> {
    Ok(SandboxSpec {
        fs_allow: fs_allow_for_phase(fs_root, staging),
        syscall_allow: SyscallProfile::Build,
        seccomp_deny_action: seccomp,
        net: effective_net_for_phase(phase, plan_net),
        uid_map: uid_map_for_phase(phase)?,
        working_dir: source_tree.to_path_buf(),
        env,
        timeout,
        hostname,
        // Thread plan.sysroot into the sandbox spec. Pre-fix this was
        // hardcoded `None`, dropping `BuildPlan.sysroot` on the floor
        // despite plan.rs documenting "pkg-build threads this into
        // spec.sysroot." Callers shipping a pre-assembled sysroot
        // had their value silently discarded.
        sysroot,
        // Default bind set (usr, etc); a build has no reason to see the
        // sysroot's /var.
        sysroot_binds: None,
        // When set, pkg-sandbox pivots the host work_dir to /build
        // inside the sandbox. spec.working_dir / fs_allow / DESTDIR
        // were already composed in the in-sandbox (/build/...) view
        // by the caller of phase_spec.
        work_dir,
        // Host-side placement of the pivot scratch mountpoint. Not a
        // build input: nothing the build sees changes with it.
        scratch_base,
    })
}

/// If `work_dir` is set (the host directory pkg-sandbox will
/// pivot to `/build`), translate a host path under it to its
/// in-sandbox equivalent under `/build`. Otherwise pass the
/// host path through unchanged.
///
/// Used so `pkg-build` can compose DESTDIR / working_dir /
/// landlock paths in the post-pivot view while the staging tree
/// the caller hands us stays a host path (the parent's
/// `walk_staging` and `check_staging_empty` need that).
pub(crate) fn translate_to_in_sandbox(host_path: &Path, work_dir: Option<&Path>) -> std::path::PathBuf {
    if let Some(wd) = work_dir {
        if let Ok(rel) = host_path.strip_prefix(wd) {
            return std::path::Path::new("/build").join(rel);
        }
    }
    host_path.to_path_buf()
}

/// Per-phase user-namespace identity policy.
///
/// `Install` runs as namespace-root because DESTDIR-style installs
/// frequently set setuid bits and non-default ownership (e.g.
/// `install -o root -g root -m 4755 ...`), which only succeed when
/// the caller is uid 0. Every other phase runs as the operator's
/// real uid (identity-mapped into the namespace), so build tools
/// that refuse to run as root (npm, yarn) and autotools macros
/// that switch behavior under uid 0 both see a normal user.
pub(crate) fn uid_map_for_phase(phase: &Phase) -> Result<pkg_sandbox::UidMap, crate::Error> {
    match phase {
        Phase::Install(_) => current_user_to_root(),
        Phase::Configure(_) | Phase::Build(_) | Phase::Check(_) | Phase::Lua(_) => {
            Ok(current_user_identity())
        }
    }
}

/// Per-phase landlock allowlist. `staging` (the package's own output tree)
/// is granted RW for every phase: `make install` writes it via DESTDIR, but
/// an out-of-source build also emits directly into it (the rustcrate probe's
/// `rustc --out-dir <staging>/rustlib` in the Build phase, and its `mkdir` in
/// Configure). Previously this was Install-only, which happened to work only
/// because `source_tree == /build` (the whole sandbox mount) covered staging
/// recursively. A `[build] subdir` build narrows `source_tree` to the member
/// crate dir, so `staging` -- a sibling under `/build` -- must be granted
/// explicitly or Configure/Build mkdir/out-dir writes are landlock-denied.
pub(crate) fn fs_allow_for_phase(source_tree: &Path, staging: &Path) -> Vec<FsRule> {
    let mut rules = vec![
        // Read the pivot root itself. It is a fresh tmpfs whose only
        // entries are the bind-mount points below (usr/etc/dev/proc/tmp/
        // build); `/oldroot` is detached post-pivot. Granting it lets a
        // physical `pwd` succeed: autoreconf's nested getcwd opendir()s
        // ".." (= "/") from the source root, and our native coreutils
        // pwd walks `..` instead of trusting $PWD. Without this the walk
        // is landlock-denied and autoreconf aborts ("cannot chdir to :").
        // Read-only, and recursive only over subtrees already granted
        // below -- it exposes nothing the build cannot already reach.
        FsRule::new("/", FsAccess::RO),
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc", FsAccess::RO),
        FsRule::new("/proc", FsAccess::RW),
        FsRule::new("/dev", FsAccess::RW),
        FsRule::new("/tmp", FsAccess::RW),
        FsRule::new(source_tree, FsAccess::RW),
    ];
    // Skip when staging aliases source_tree (the Check phase passes
    // source_tree as a placeholder): source_tree already has an RW rule, and a
    // second rule on the identical path is a DuplicateFsRule launch error.
    if staging != source_tree {
        rules.push(FsRule::new(staging, FsAccess::RW));
    }
    rules
}

fn run_lua_phase(script: &LuaScript) -> Result<(), Error> {
    let mut sandbox = pkg_lua::LuaSandbox::create(LUA_MEMORY_CAP_BYTES, LUA_INSTRUCTION_CAP)
        .map_err(|source| Error::LuaFailed {
            script: script.name.clone(),
            source,
        })?;
    sandbox
        .open_safe_stdlib()
        .map_err(|source| Error::LuaFailed {
            script: script.name.clone(),
            source,
        })?;
    sandbox
        .run(&script.source)
        .map_err(|source| Error::LuaFailed {
            script: script.name.clone(),
            source,
        })
}

fn check_staging_empty(staging: &Path) -> Result<(), Error> {
    let mut iter = std::fs::read_dir(staging).map_err(|source| Error::StagingWalk {
        path: staging.to_path_buf(),
        source,
    })?;
    if iter.next().is_some() {
        return Err(Error::StagingNotEmpty(staging.to_path_buf()));
    }
    Ok(())
}

// Check gets a private loopback; Build and Install stay fully networkless.
//
// The asymmetry is deliberate. Build and Install feed the artifact, so any
// network -- even a private lo -- is a build input that could vary the
// output, and they are clamped off regardless of what the plan asked for.
// Check runs after the reproducibility gate, against artifacts that are
// already built, compared and published, so nothing it observes can reach
// the output. That is what makes lo free to grant there.
//
// It buys a lot: suites that stand up a shim daemon on 127.0.0.1 and talk
// to themselves (rsync's daemon tests, perl's dist/IO socket tests) get
// ENETUNREACH today and either fail en masse or wedge the whole run. The
// netns is unshared per sandbox either way, so lo carries no reachability
// to the host or to a concurrent build -- see the isolation tests in
// pkg-sandbox/tests/escape.rs.
pub(crate) fn effective_net_for_phase(phase: &Phase, plan_net: NetMode) -> NetMode {
    match phase {
        Phase::Configure(_) | Phase::Lua(_) => plan_net,
        Phase::Check(_) => NetMode::Loopback,
        Phase::Build(_) | Phase::Install(_) => NetMode::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::LuaScript;
    use pkg_sandbox::Command;

    fn c() -> Command {
        Command::new("/usr/bin/true")
    }

    #[test]
    fn phase_spec_threads_plan_sysroot_into_sandbox_spec() {
        // Regression: pre-fix, phase_spec hardcoded sysroot: None
        // and ignored BuildPlan.sysroot entirely -- the plan-level
        // field was documented as "pkg-build threads this into
        // spec.sysroot" but the wiring was missing. Callers who set
        // a pre-assembled sysroot on the plan got it silently
        // discarded. Pin the threading by name so any future
        // refactor that drops it again trips this assertion.
        use std::path::PathBuf;
        let sysroot = PathBuf::from("/var/lib/ur/sysroots/stage1");
        let spec = phase_spec(
            &Phase::Build(c()),
            NetMode::None,
            &PathBuf::from("/work/src"),
            &PathBuf::from("/work/src"),
            &PathBuf::from("/work/stage"),
            vec![],
            Some(sysroot.clone()),
            None,
            None,
            PHASE_TIMEOUT,
            None,
            SeccompDenyAction::Fatal,
        )
        .expect("Build phase is infallible");
        assert_eq!(spec.sysroot, Some(sysroot));
    }

    #[test]
    fn phase_spec_fs_root_widens_fs_allow_without_moving_working_dir() {
        // The whole point of decoupling fs_root from source_tree: a
        // [build] subdir recipe (perf/tools-perf class) needs its cwd
        // to stay the narrow member dir (working_dir must track
        // source_tree, unchanged) while the landlock RW grant needs to
        // cover a wider root (fs_root) so the build can legitimately
        // write into a sibling directory outside that member dir.
        use std::path::PathBuf;
        let source_tree = PathBuf::from("/build/tools/perf");
        let fs_root = PathBuf::from("/build");
        let staging = PathBuf::from("/build/staging/make");
        let spec = phase_spec(
            &Phase::Build(c()),
            NetMode::None,
            &source_tree,
            &fs_root,
            &staging,
            vec![],
            None,
            None,
            None,
            PHASE_TIMEOUT,
            None,
            SeccompDenyAction::Fatal,
        )
        .expect("Build phase is infallible");
        assert_eq!(spec.working_dir, source_tree, "cwd must stay the narrow member dir");
        assert!(
            spec.fs_allow.iter().any(|r| r.path == fs_root && r.access == FsAccess::RW),
            "fs_allow must grant RW on the wider fs_root, not just source_tree: {:?}",
            spec.fs_allow
        );
    }

    #[test]
    fn phase_spec_none_sysroot_means_no_sysroot() {
        // The Option<PathBuf> shape is preserved end-to-end: None
        // in, None out. Pre-fix this was the ONLY behavior; the
        // test ensures we didn't accidentally introduce a default
        // when adding the parameter.
        use std::path::PathBuf;
        let spec = phase_spec(
            &Phase::Build(c()),
            NetMode::None,
            &PathBuf::from("/work/src"),
            &PathBuf::from("/work/src"),
            &PathBuf::from("/work/stage"),
            vec![],
            None,
            None,
            None,
            PHASE_TIMEOUT,
            None,
            SeccompDenyAction::Fatal,
        )
        .expect("Build phase is infallible");
        assert_eq!(spec.sysroot, None);
    }

    #[test]
    fn phase_spec_threads_plan_work_dir_into_sandbox_spec() {
        // Pin the threading: BuildPlan.work_dir must reach
        // SandboxSpec.work_dir so pkg-sandbox knows to pivot.
        // Future refactor that drops this would silently lose
        // the pivot and trip the gmp/binutils class of repro
        // failures again.
        use std::path::PathBuf;
        let wd = PathBuf::from("/host/work/job/build-1");
        let spec = phase_spec(
            &Phase::Build(c()),
            NetMode::None,
            &PathBuf::from("/build"),
            &PathBuf::from("/build"),
            &PathBuf::from("/build/staging/auto"),
            vec![],
            None,
            Some(wd.clone()),
            None,
            PHASE_TIMEOUT,
            None,
            SeccompDenyAction::Fatal,
        )
        .expect("Build phase is infallible");
        assert_eq!(spec.work_dir, Some(wd));
    }

    #[test]
    fn translate_to_in_sandbox_swaps_work_dir_prefix() {
        use std::path::PathBuf;
        let wd = PathBuf::from("/host/work/job/build-1");
        let out = translate_to_in_sandbox(
            Path::new("/host/work/job/build-1/staging/auto"),
            Some(&wd),
        );
        assert_eq!(out, PathBuf::from("/build/staging/auto"));
    }

    #[test]
    fn translate_to_in_sandbox_passes_unrelated_paths_through() {
        use std::path::PathBuf;
        let wd = PathBuf::from("/host/work/job/build-1");
        let out = translate_to_in_sandbox(Path::new("/elsewhere"), Some(&wd));
        assert_eq!(out, PathBuf::from("/elsewhere"));
    }

    #[test]
    fn translate_to_in_sandbox_is_noop_when_work_dir_none() {
        use std::path::PathBuf;
        let out = translate_to_in_sandbox(Path::new("/host/whatever"), None);
        assert_eq!(out, PathBuf::from("/host/whatever"));
    }

    #[test]
    fn fs_allow_grants_staging_rw() {
        use std::path::PathBuf;
        // Staging is granted for every phase: an out-of-source build (the
        // rustcrate probe) writes directly into it during Configure/Build, not
        // just Install. A `[build] subdir` build narrows source_tree to the
        // member dir, so staging must be an explicit rule -- not merely covered
        // by a source_tree == /build umbrella.
        let stage = PathBuf::from("/work/stage");
        let rules = fs_allow_for_phase(&PathBuf::from("/work/src"), &stage);
        let stage_rule = rules.iter().find(|r| r.path == stage).expect("staging rule");
        assert_eq!(stage_rule.access, FsAccess::RW);
    }

    #[test]
    fn fs_allow_always_grants_source_tree_rw() {
        use std::path::PathBuf;
        let src = PathBuf::from("/work/src");
        let stage = PathBuf::from("/work/stage");
        let rules = fs_allow_for_phase(&src, &stage);
        let src_rule = rules.iter().find(|r| r.path == src).expect("src rule");
        assert_eq!(src_rule.access, FsAccess::RW);
    }

    #[test]
    fn effective_net_clamps_build_and_install_to_none() {
        for plan_net in [NetMode::None, NetMode::Loopback, NetMode::Full] {
            for ctor in [Phase::Build as fn(Command) -> Phase, Phase::Install] {
                assert_eq!(
                    effective_net_for_phase(&ctor(c()), plan_net),
                    NetMode::None,
                    "plan_net={plan_net:?} ctor varied"
                );
            }
        }
    }

    #[test]
    fn effective_net_gives_check_loopback_regardless_of_plan_net() {
        // Check runs after the reproducibility gate, so lo cannot reach the
        // artifact. Every plan_net lands on Loopback: None is lifted (that is
        // the point -- suites needing a 127.0.0.1 shim daemon), and Full is
        // still clamped down, because "after the gate" is not a licence to
        // reach the host network.
        for plan_net in [NetMode::None, NetMode::Loopback, NetMode::Full] {
            assert_eq!(
                effective_net_for_phase(&Phase::Check(c()), plan_net),
                NetMode::Loopback,
                "plan_net={plan_net:?}"
            );
        }
    }

    #[test]
    fn effective_net_passes_plan_net_through_for_configure() {
        for plan_net in [NetMode::None, NetMode::Loopback, NetMode::Full] {
            assert_eq!(
                effective_net_for_phase(&Phase::Configure(c()), plan_net),
                plan_net
            );
        }
    }

    #[test]
    fn effective_net_passes_plan_net_through_for_lua() {
        let s = LuaScript {
            name: "n".into(),
            source: "".into(),
        };
        for plan_net in [NetMode::None, NetMode::Loopback, NetMode::Full] {
            assert_eq!(
                effective_net_for_phase(&Phase::Lua(s.clone()), plan_net),
                plan_net
            );
        }
    }

    #[test]
    fn check_staging_empty_passes_on_empty_dir() {
        let d = tempfile::tempdir().unwrap();
        check_staging_empty(d.path()).unwrap();
    }

    #[test]
    fn check_staging_empty_rejects_non_empty_dir() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("x"), b"").unwrap();
        match check_staging_empty(d.path()) {
            Err(Error::StagingNotEmpty(got)) => assert_eq!(got, d.path()),
            other => panic!("expected StagingNotEmpty, got {other:?}"),
        }
    }

    #[test]
    fn check_staging_empty_missing_dir_is_staging_walk_error() {
        let p = std::path::Path::new("/nonexistent/staging/path");
        match check_staging_empty(p) {
            Err(Error::StagingWalk { path, .. }) => assert_eq!(path, p),
            other => panic!("expected StagingWalk, got {other:?}"),
        }
    }

    #[test]
    fn run_rejects_relative_staging() {
        use std::path::PathBuf;
        let plan = BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![Phase::Build(c())],
            env: vec![(SOURCE_DATE_EPOCH.into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, Path::new("staging")) {
            Err(Error::StagingNotAbsolute(got)) => assert_eq!(got, PathBuf::from("staging")),
            other => panic!("expected StagingNotAbsolute, got {other:?}"),
        }
    }

    #[test]
    fn run_rejects_missing_source_date_epoch() {
        use std::path::PathBuf;
        let staging = tempfile::tempdir().unwrap();
        let plan = BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![Phase::Build(c())],
            env: vec![],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, staging.path()) {
            Err(Error::MissingSourceDateEpoch) => {}
            other => panic!("expected MissingSourceDateEpoch, got {other:?}"),
        }
    }

    #[test]
    fn lua_only_plan_runs_in_process_no_sandbox_spawn() {
        use std::path::PathBuf;
        let staging = tempfile::tempdir().unwrap();
        let plan = BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![Phase::Lua(LuaScript {
                name: "noop".into(),
                source: "assert(1 + 2 == 3)\n".into(),
            })],
            env: vec![(SOURCE_DATE_EPOCH.into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        let out = run(plan, staging.path()).unwrap();
        assert!(out.files.is_empty(), "Lua phase does not populate staging");
        let banner = b"=== phase: lua (noop) ===\n";
        assert!(
            out.log.windows(banner.len()).any(|w| w == banner),
            "log must record the Lua phase banner"
        );
    }

    #[test]
    fn lua_syntax_error_surfaces_as_lua_failed() {
        use std::path::PathBuf;
        let staging = tempfile::tempdir().unwrap();
        let plan = BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![Phase::Lua(LuaScript {
                name: "bad".into(),
                source: "local x =\n".into(),
            })],
            env: vec![(SOURCE_DATE_EPOCH.into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, staging.path()) {
            Err(Error::LuaFailed {
                script,
                source: pkg_lua::Error::Syntax,
            }) => assert_eq!(script, "bad"),
            other => panic!("expected LuaFailed(Syntax) for 'bad', got {other:?}"),
        }
    }

    #[test]
    fn run_propagates_plan_validate_error() {
        use std::path::PathBuf;
        let staging = tempfile::tempdir().unwrap();
        let plan = BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![],
            env: vec![(SOURCE_DATE_EPOCH.into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, staging.path()) {
            Err(Error::EmptyPhases) => {}
            other => panic!("expected EmptyPhases, got {other:?}"),
        }
    }

    #[test]
    fn run_rejects_non_empty_staging() {
        use std::path::PathBuf;
        let staging = tempfile::tempdir().unwrap();
        std::fs::write(staging.path().join("leftover"), b"stale").unwrap();
        let plan = BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![Phase::Build(c())],
            env: vec![(SOURCE_DATE_EPOCH.into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, staging.path()) {
            Err(Error::StagingNotEmpty(got)) => assert_eq!(got, staging.path()),
            other => panic!("expected StagingNotEmpty, got {other:?}"),
        }
    }

    // Pin the numeric constants. Cargo-mutants would otherwise mutate
    // the `*` in `30 * 60` / `64 * 1024 * 1024` / `100_000_000` to
    // `+`, silently shrinking the limits, with no consumer test that
    // observes the value.
    #[test]
    fn phase_timeout_is_two_hours() {
        assert_eq!(PHASE_TIMEOUT.as_secs(), 7200);
    }

    #[test]
    fn phase_spec_honors_supplied_timeout() {
        use std::path::PathBuf;
        let custom = Duration::from_secs(48 * 60 * 60);
        let spec = phase_spec(
            &Phase::Build(c()),
            NetMode::None,
            &PathBuf::from("/work/src"),
            &PathBuf::from("/work/src"),
            &PathBuf::from("/work/stage"),
            vec![],
            None,
            None,
            None,
            custom,
            None,
            SeccompDenyAction::Fatal,
        )
        .expect("Build phase is infallible");
        assert_eq!(spec.timeout, custom);
    }

    #[test]
    fn lua_memory_cap_is_64_mib() {
        assert_eq!(LUA_MEMORY_CAP_BYTES, 67_108_864);
    }

    #[test]
    fn lua_instruction_cap_is_one_hundred_million() {
        assert_eq!(LUA_INSTRUCTION_CAP, 100_000_000);
    }

    #[test]
    fn install_phase_maps_to_namespace_root_and_subuid_range() {
        // DESTDIR install needs uid 0 inside for chown / setuid
        // mode bits to take effect. Inside == 0 -> outside ==
        // operator's real uid (no real-root escalation). A second
        // range covers the operator's /etc/subuid allocation so
        // `install -o foo` resolves at chown time via newuidmap.
        // Skip on hosts where the operator has no /etc/subuid entry
        // (CI runners without rootless config; rare on dev hosts).
        let map = match uid_map_for_phase(&Phase::Install(c())) {
            Ok(m) => m,
            Err(crate::Error::SubuidMissing { .. })
            | Err(crate::Error::SubgidMissing { .. }) => {
                eprintln!(
                    "skipping: /etc/subuid or /etc/subgid is not configured for current user"
                );
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        assert_eq!(map.uid_ranges.len(), 2, "expected operator->root + subuid range");
        assert_eq!(map.uid_ranges[0].inside, 0);
        assert_eq!(map.uid_ranges[0].count, 1);
        assert_eq!(map.uid_ranges[1].inside, 1);
        assert!(
            map.uid_ranges[1].count > 0,
            "subuid range count must be non-zero"
        );
        assert_eq!(map.gid_ranges.len(), 2, "gid_ranges parallel uid_ranges");
    }

    #[test]
    fn configure_build_check_lua_map_to_non_root() {
        // Identity-mapped: inside-uid == outside-uid (operator's
        // real uid). configure / make / check / lua see a normal
        // user, not uid 0. Tools that refuse uid 0 (npm, yarn)
        // behave normally; autotools macros don't switch into
        // root-special-case branches. We don't probe getuid here
        // (would need a local `#![allow(unsafe_code)]`); the
        // contract we're locking in is "inside == outside",
        // which holds regardless of value.
        for ctor in [
            Phase::Configure as fn(pkg_sandbox::Command) -> Phase,
            Phase::Build,
            Phase::Check,
        ] {
            let map = uid_map_for_phase(&ctor(c())).expect("non-install phases are infallible");
            assert_eq!(map.uid_ranges.len(), 1);
            assert_eq!(
                map.uid_ranges[0].inside, map.uid_ranges[0].outside,
                "non-install phase must be identity-mapped (inside == outside)"
            );
            assert_ne!(
                map.uid_ranges[0].inside, 0,
                "non-install phase must not run as namespace-root (test must be \
                 run by a non-root user; otherwise identity-mapping IS root)"
            );
        }
        let lua_map = uid_map_for_phase(&Phase::Lua(LuaScript {
            name: "test".into(),
            source: "-- noop".into(),
        }))
        .expect("lua phase is infallible");
        assert_eq!(
            lua_map.uid_ranges[0].inside, lua_map.uid_ranges[0].outside,
            "lua phase must be identity-mapped"
        );
    }

    #[test]
    fn shell_quote_passes_through_safe_words() {
        assert_eq!(shell_quote("hello"), "hello");
        assert_eq!(shell_quote("/usr/bin/cc"), "/usr/bin/cc");
        assert_eq!(shell_quote("-Wall"), "-Wall");
        assert_eq!(shell_quote("CFLAGS=-O2"), "CFLAGS=-O2");
        assert_eq!(shell_quote("a.b-c_d/e:f+g,h%i@j"), "a.b-c_d/e:f+g,h%i@j");
    }

    #[test]
    fn shell_quote_wraps_values_with_special_chars() {
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("with space"), "'with space'");
        assert_eq!(shell_quote("a*b"), "'a*b'");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
        assert_eq!(shell_quote("a;b|c"), "'a;b|c'");
        assert_eq!(shell_quote("she said 'hi'"), "'she said '\\''hi'\\'''");
    }

    #[test]
    fn write_phase_trace_emits_env_then_command() {
        let env = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("SOURCE_DATE_EPOCH".into(), "1234567890".into()),
            ("CFLAGS".into(), "-O2 -g".into()),
        ];
        let cmd = Command::new("/bin/sh").arg("-c").arg("echo hi");
        let mut log = Vec::new();
        write_phase_trace(&mut log, &env, &cmd);
        let out = String::from_utf8(log).unwrap();
        assert_eq!(
            out,
            "\
+ PATH=/usr/bin:/bin
+ SOURCE_DATE_EPOCH=1234567890
+ CFLAGS='-O2 -g'
+ /bin/sh -c 'echo hi'
",
        );
    }

    #[test]
    fn write_phase_trace_handles_empty_env_and_no_args() {
        let cmd = Command::new("/usr/bin/true");
        let mut log = Vec::new();
        write_phase_trace(&mut log, &[], &cmd);
        assert_eq!(String::from_utf8(log).unwrap(), "+ /usr/bin/true\n");
    }

    #[test]
    fn tee_sink_accumulates_bytes_and_reports_full_length() {
        // write() must return the full chunk length and append every
        // byte to the shared buffer; unwrap_capture must hand back the
        // accumulated bytes verbatim. Pins both against the
        // Ok(0)/Ok(1) and vec![]/vec![0]/vec![1] body replacements.
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        let buf = Arc::new(Mutex::new(Vec::new()));
        let mut sink = TeeSink(Arc::clone(&buf));
        assert_eq!(sink.write(b"hello").unwrap(), 5);
        assert_eq!(sink.write(b" world").unwrap(), 6);
        sink.flush().unwrap();
        drop(sink);
        assert_eq!(unwrap_capture(buf), b"hello world".to_vec());
    }
}
