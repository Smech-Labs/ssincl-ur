//! Debug-symbol stripping, run between the install phase and the staging
//! walk. ELF binaries are stripped and their debug data separated into
//! `/usr/lib/debug` (see `docs/design/debuginfo.md`). The build-id is read
//! host-side via `pkg-strip`; the actual eu-strip separation runs IN the
//! build sandbox against the buildroot's toolchain. When a debugsrc request
//! is present, `debugedit` runs at the same hook (also in-sandbox) to copy
//! DWARF-referenced sources into `/usr/src/debug/<N>-<V>/` and rewrite the
//! comp-dir to point there.
//!
//! Order within the pass: scan -> debugedit -> eu-strip -> verify. debugedit
//! edits the DWARF of the *unstripped* binary, before the split, because
//! eu-strip stamps a `.gnu_debuglink` CRC over the `.debug` file it writes
//! and gdb silently discards a debug file that no longer matches it.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkg_format::FileEntry;
use pkg_sandbox::{
    Command, FsAccess, FsRule, NetMode, SandboxSpec, SeccompDenyAction, SyscallProfile, UidMap,
    spawn_command_streaming,
};
use pkg_strip::{Separator, StripConfig};

use crate::error::Error;
use crate::run::translate_to_in_sandbox;
use crate::uid::current_user_to_root;

/// Absolute path of eu-strip inside the buildroot. elfutils installs here.
const EU_STRIP: &str = "/usr/bin/eu-strip";

/// Absolute path of objcopy inside the buildroot (binutils). Only run when
/// a static archive carries GCC LTO bytecode, which binutils always
/// accompanies.
const OBJCOPY: &str = "/usr/bin/objcopy";

/// Absolute path of debugedit inside the buildroot. The debugedit package
/// installs here; used for debugsrc generation.
const DEBUGEDIT: &str = "/usr/bin/debugedit";

/// Whether the runner strips ELF and emits a separate debug tree.
///
/// `Off` skips the pass entirely. `Separate` and `SeparateRequired` both
/// strip; they differ only in how a missing eu-strip is handled:
///
/// - `Separate` -- best-effort. eu-strip absence is a soft warning
///   (binaries ship unstripped, no debuginfo). Used for host-toolchain
///   builds (stage0 seed builds, `host_only` recipes) that rely on the
///   host's eu-strip, which may be absent.
/// - `SeparateRequired` -- eu-strip absence is a hard error. Used for
///   sysroot-assembled builds (stage1+), where the dispatcher provisions
///   elfutils into the closure, so a miss signals a real regression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StripPolicy {
    #[default]
    Off,
    Separate,
    SeparateRequired,
}

impl StripPolicy {
    pub fn is_on(self) -> bool {
        !matches!(self, StripPolicy::Off)
    }

    pub fn requires_tool(self) -> bool {
        matches!(self, StripPolicy::SeparateRequired)
    }
}

/// Request to generate the `debugsrc` subpackage during the strip pass.
///
/// Only meaningful when strip is on (debugsrc mines the same DWARF the strip
/// pass separates, just ahead of it). `name`/`version` name the shipped dir
/// `/usr/src/debug/<name>-<version>`. `required` makes a missing debugedit a
/// hard error (like `StripPolicy::SeparateRequired` for eu-strip); otherwise
/// its absence is a warning and no debug sources ship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugsrcRequest {
    pub name: String,
    pub version: String,
    pub required: bool,
}

pub(crate) struct StripStep {
    pub build_ids: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

/// Strip the staging tree. `staging_host` is the parent-visible path;
/// `staging_in_sandbox` is its post-pivot (`/build/...`) view when a
/// work_dir pivot is active, else the same path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn strip_staging(
    staging_host: &Path,
    staging_in_sandbox: &Path,
    sysroot: Option<&Path>,
    env: &[(String, String)],
    work_dir: Option<&Path>,
    scratch_base: Option<&Path>,
    source_tree: &Path,
    timeout: Duration,
    hostname: Option<&str>,
    require_tool: bool,
    debugsrc: Option<&DebugsrcRequest>,
    strip_exempt: Option<&dyn Fn(&str) -> bool>,
) -> Result<StripStep, Error> {
    strip_lto_archives(
        staging_host,
        staging_in_sandbox,
        sysroot,
        env,
        work_dir,
        scratch_base,
        timeout,
        hostname,
    )?;

    // Some trees ship ELF that eu-strip silently ruins -- rustlib crate
    // metadata, foreign-CPU firmware images. pkg_strip::is_strip_exempt owns
    // the list and the reasoning for each entry. A recipe names its own
    // (rr's librrpage.so) through `strip_exempt`.
    let entries: Vec<_> = pkg_strip::scan(staging_host)
        .map_err(Error::Strip)?
        .into_iter()
        .filter(|e| !pkg_strip::is_strip_exempt(&e.install_path))
        .filter(|e| !strip_exempt.is_some_and(|f| f(&e.install_path)))
        .collect();
    let mut step = StripStep { build_ids: BTreeMap::new(), warnings: Vec::new() };
    if entries.is_empty() {
        return Ok(step);
    }

    // The build-id note lives in the binary whether or not we separate
    // debug data, so record it from the scan regardless.
    for e in &entries {
        if let Some(id) = &e.build_id {
            step.build_ids.insert(e.install_path.clone(), id.clone());
        }
    }

    let uid_map = current_user_to_root()?;
    let sep = SandboxEuStrip {
        staging_in_sandbox: staging_in_sandbox.to_path_buf(),
        sysroot: sysroot.map(Path::to_path_buf),
        env: env.to_vec(),
        work_dir: work_dir.map(Path::to_path_buf),
        scratch_base: scratch_base.map(Path::to_path_buf),
        timeout,
        hostname: hostname.map(str::to_string),
        uid_map: uid_map.clone(),
        captured: Arc::new(Mutex::new(Vec::new())),
    };

    if !sep.eu_strip_available()? {
        if require_tool {
            return Err(Error::StripToolUnavailable { count: entries.len() });
        }
        step.warnings.push(format!(
            "strip enabled but {EU_STRIP} is unavailable in the build environment; \
             shipping {n} ELF file(s) unstripped and emitting no debuginfo",
            n = entries.len()
        ));
        return Ok(step);
    }

    // debugsrc runs FIRST, against the unstripped binaries. eu-strip stamps a
    // .gnu_debuglink CRC over the .debug file it writes, and gdb silently
    // discards a debug file whose CRC disagrees -- so the comp-dir rewrite
    // must land before the split, never after it. See pkg_strip's
    // generate_debugsrc; verify_debug_links below is the guard.
    if let Some(req) = debugsrc {
        let editor = SandboxDebugedit {
            staging_in_sandbox: staging_in_sandbox.to_path_buf(),
            sysroot: sysroot.map(Path::to_path_buf),
            env: env.to_vec(),
            work_dir: work_dir.map(Path::to_path_buf),
            scratch_base: scratch_base.map(Path::to_path_buf),
            timeout,
            hostname: hostname.map(str::to_string),
            uid_map,
            captured: Arc::new(Mutex::new(Vec::new())),
        };
        if !editor.debugedit_available()? {
            if req.required {
                return Err(Error::DebugsrcToolUnavailable { count: entries.len() });
            }
            step.warnings.push(format!(
                "debugsrc enabled but {DEBUGEDIT} is unavailable in the build environment; \
                 shipping no debug sources for {n} binary(ies)",
                n = entries.len()
            ));
        } else {
            // base_dir is the in-sandbox comp-dir (the /build pivot) debugedit
            // matches with -b; source_root is the host tree that maps to it,
            // where the base-stripped listed paths are read from. Without a
            // pivot the two coincide.
            let cfg = pkg_strip::DebugsrcConfig {
                name: req.name.clone(),
                version: req.version.clone(),
                base_dir: source_tree.to_string_lossy().into_owned(),
                source_root: crate::run::translate_to_host(source_tree, work_dir),
            };
            let dout = pkg_strip::generate_debugsrc(staging_host, &entries, &editor, &cfg)
                .map_err(Error::Strip)?;
            for w in dout.warnings {
                step.warnings.push(format!("debugsrc: {}: {}", w.install_path, w.message));
            }
        }
    }

    let outcome = pkg_strip::strip_entries(staging_host, &entries, &sep, &StripConfig::default())
        .map_err(Error::Strip)?;
    for w in outcome.warnings {
        step.warnings.push(format!("strip: {}: {}", w.install_path, w.message));
    }

    // A debug subpackage whose debuglink CRC is stale is indistinguishable
    // from a good one until someone opens gdb on a crash, so this is a hard
    // error rather than another line in the warning list.
    let broken = pkg_strip::verify_debug_links(staging_host, &outcome.stripped)
        .map_err(Error::Strip)?;
    if let Some(first) = broken.first() {
        return Err(Error::DebugLinkBroken {
            count: broken.len(),
            first: format!("{}: {}", first.install_path, first.message),
        });
    }
    Ok(step)
}

/// GCC LTO bytecode leaves every shipped static archive before anything
/// else in the pass (debuginfo.md, "What gets stripped"). Archives without
/// it are never touched, so a build without LTO never needs objcopy.
#[allow(clippy::too_many_arguments)]
fn strip_lto_archives(
    staging_host: &Path,
    staging_in_sandbox: &Path,
    sysroot: Option<&Path>,
    env: &[(String, String)],
    work_dir: Option<&Path>,
    scratch_base: Option<&Path>,
    timeout: Duration,
    hostname: Option<&str>,
) -> Result<(), Error> {
    let archives = pkg_strip::scan_lto_archives(staging_host).map_err(Error::Strip)?;
    if archives.is_empty() {
        return Ok(());
    }
    let stripper = SandboxObjcopy {
        spec: strip_sandbox_spec(
            staging_in_sandbox,
            &sysroot.map(Path::to_path_buf),
            env,
            &work_dir.map(Path::to_path_buf),
            &scratch_base.map(Path::to_path_buf),
            timeout,
            &hostname.map(str::to_string),
            &current_user_to_root()?,
        ),
        work_dir: work_dir.map(Path::to_path_buf),
        captured: Arc::new(Mutex::new(Vec::new())),
    };
    if !tool_available(stripper.spec.clone(), OBJCOPY)? {
        return Err(Error::LtoStripToolUnavailable { count: archives.len() });
    }
    pkg_strip::strip_lto_archives(staging_host, &archives, &stripper).map_err(Error::Strip)
}

/// An `LtoStripper` that runs objcopy inside the build sandbox.
struct SandboxObjcopy {
    spec: SandboxSpec,
    work_dir: Option<PathBuf>,
    captured: Arc<Mutex<Vec<u8>>>,
}

impl pkg_strip::LtoStripper for SandboxObjcopy {
    fn strip_lto(&self, archive: &Path) -> Result<(), pkg_strip::Error> {
        let in_archive = translate_to_in_sandbox(archive, self.work_dir.as_deref());
        let Some(a) = in_archive.to_str() else {
            return Err(pkg_strip::Error::NonUtf8Path(archive.to_path_buf()));
        };
        let argv = pkg_strip::lto_strip_argv(a);
        let cmd = Command::new(OBJCOPY).args(argv.into_iter().skip(1));
        let sink = || CaptureSink(Arc::clone(&self.captured));
        let status = spawn_command_streaming(self.spec.clone(), cmd, sink(), sink()).map_err(
            |e| pkg_strip::Error::LtoStrip {
                input: archive.to_path_buf(),
                message: format!("sandbox launch: {e}"),
            },
        )?;
        if !status.success() {
            return Err(pkg_strip::Error::LtoStrip {
                input: archive.to_path_buf(),
                message: format!(
                    "objcopy exited with {status:?}: {}",
                    String::from_utf8_lossy(&self.captured.lock().map(|b| b.clone()).unwrap_or_default())
                ),
            });
        }
        Ok(())
    }
}

pub(crate) fn apply_build_ids(files: &mut [FileEntry], build_ids: &BTreeMap<String, String>) {
    for f in files.iter_mut() {
        if let FileEntry::Regular(r) = f {
            if let Some(id) = build_ids.get(&r.path) {
                r.build_id = Some(id.clone());
            }
        }
    }
}

/// A `Separator` that runs eu-strip inside the build sandbox.
struct SandboxEuStrip {
    staging_in_sandbox: PathBuf,
    sysroot: Option<PathBuf>,
    env: Vec<(String, String)>,
    work_dir: Option<PathBuf>,
    scratch_base: Option<PathBuf>,
    timeout: Duration,
    hostname: Option<String>,
    uid_map: UidMap,
    captured: Arc<Mutex<Vec<u8>>>,
}

/// The sandbox spec shared by the eu-strip and debugedit passes: both run a
/// fixed buildroot tool over the staging tree with no network. Only the
/// staging tree is writable; `/usr` is RX for the tool and its libraries.
#[allow(clippy::too_many_arguments)]
fn strip_sandbox_spec(
    staging_in_sandbox: &Path,
    sysroot: &Option<PathBuf>,
    env: &[(String, String)],
    work_dir: &Option<PathBuf>,
    scratch_base: &Option<PathBuf>,
    timeout: Duration,
    hostname: &Option<String>,
    uid_map: &UidMap,
) -> SandboxSpec {
    SandboxSpec {
        fs_allow: vec![
            FsRule::new("/usr", FsAccess::RX),
            FsRule::new("/etc", FsAccess::RO),
            FsRule::new("/proc", FsAccess::RW),
            FsRule::new("/dev", FsAccess::RW),
            FsRule::new("/tmp", FsAccess::RW),
            FsRule::new(staging_in_sandbox, FsAccess::RW),
        ],
        syscall_allow: SyscallProfile::Build,
        // A fixed toolchain that never pokes a gap syscall, so keep the loud
        // default.
        seccomp_deny_action: SeccompDenyAction::Fatal,
        net: NetMode::None,
        uid_map: uid_map.clone(),
        working_dir: staging_in_sandbox.to_path_buf(),
        env: env.to_vec(),
        timeout,
        hostname: hostname.clone(),
        kernel: Some(crate::canonical::canonical_kernel()),
        sysroot: sysroot.clone(),
        sysroot_binds: None,
        work_dir: work_dir.clone(),
        scratch_base: scratch_base.clone(),
    }
}

impl SandboxEuStrip {
    fn spec(&self) -> SandboxSpec {
        strip_sandbox_spec(
            &self.staging_in_sandbox,
            &self.sysroot,
            &self.env,
            &self.work_dir,
            &self.scratch_base,
            self.timeout,
            &self.hostname,
            &self.uid_map,
        )
    }

    fn eu_strip_available(&self) -> Result<bool, Error> {
        tool_available(self.spec(), EU_STRIP)
    }
}

impl Separator for SandboxEuStrip {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), pkg_strip::Error> {
        let in_input = translate_to_in_sandbox(input, self.work_dir.as_deref());
        let in_debug = translate_to_in_sandbox(debug_out, self.work_dir.as_deref());
        let (Some(i), Some(d)) = (in_input.to_str(), in_debug.to_str()) else {
            return Err(pkg_strip::Error::NonUtf8Path(input.to_path_buf()));
        };
        // pkg_strip::eu_strip_argv owns the canonical flag set; we exec the
        // buildroot's absolute eu-strip with its argument tail.
        let argv = pkg_strip::eu_strip_argv(i, d);
        let cmd = Command::new(EU_STRIP).args(argv.into_iter().skip(1));
        let sink = || CaptureSink(Arc::clone(&self.captured));
        let status =
            spawn_command_streaming(self.spec(), cmd, sink(), sink()).map_err(|e| {
                pkg_strip::Error::Separator {
                    input: input.to_path_buf(),
                    message: format!("sandbox launch: {e}"),
                }
            })?;
        if !status.success() {
            return Err(pkg_strip::Error::Separator {
                input: input.to_path_buf(),
                message: format!("eu-strip exited with {status:?}"),
            });
        }
        Ok(())
    }
}

/// A `DebugEditor` that runs debugedit inside the build sandbox, symmetric to
/// [`SandboxEuStrip`]. It only touches the staging tree (the `.debug` file it
/// rewrites and the scratch source-list it writes); the source copy itself is
/// done host-side by `pkg_strip::generate_debugsrc`.
struct SandboxDebugedit {
    staging_in_sandbox: PathBuf,
    sysroot: Option<PathBuf>,
    env: Vec<(String, String)>,
    work_dir: Option<PathBuf>,
    scratch_base: Option<PathBuf>,
    timeout: Duration,
    hostname: Option<String>,
    uid_map: UidMap,
    captured: Arc<Mutex<Vec<u8>>>,
}

impl SandboxDebugedit {
    fn spec(&self) -> SandboxSpec {
        strip_sandbox_spec(
            &self.staging_in_sandbox,
            &self.sysroot,
            &self.env,
            &self.work_dir,
            &self.scratch_base,
            self.timeout,
            &self.hostname,
            &self.uid_map,
        )
    }

    fn debugedit_available(&self) -> Result<bool, Error> {
        tool_available(self.spec(), DEBUGEDIT)
    }
}

impl pkg_strip::DebugEditor for SandboxDebugedit {
    fn rewrite_and_list(
        &self,
        debug_file: &Path,
        base_dir: &str,
        dest_dir: &str,
        list_out: &Path,
    ) -> Result<(), pkg_strip::Error> {
        let in_debug = translate_to_in_sandbox(debug_file, self.work_dir.as_deref());
        let in_list = translate_to_in_sandbox(list_out, self.work_dir.as_deref());
        let (Some(d), Some(l)) = (in_debug.to_str(), in_list.to_str()) else {
            return Err(pkg_strip::Error::NonUtf8Path(debug_file.to_path_buf()));
        };
        // pkg_strip::debugedit_argv owns the canonical flag set; base_dir and
        // dest_dir are in-sandbox/logical strings, passed through verbatim.
        let argv = pkg_strip::debugedit_argv(d, base_dir, dest_dir, l);
        let cmd = Command::new(DEBUGEDIT).args(argv.into_iter().skip(1));
        let sink = || CaptureSink(Arc::clone(&self.captured));
        let status =
            spawn_command_streaming(self.spec(), cmd, sink(), sink()).map_err(|e| {
                pkg_strip::Error::DebugEdit {
                    input: debug_file.to_path_buf(),
                    message: format!("sandbox launch: {e}"),
                }
            })?;
        if !status.success() {
            return Err(pkg_strip::Error::DebugEdit {
                input: debug_file.to_path_buf(),
                message: format!("debugedit exited with {status:?}"),
            });
        }
        Ok(())
    }
}

struct CaptureSink(Arc<Mutex<Vec<u8>>>);

impl Write for CaptureSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("strip capture buffer poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Probe `tool --version` in the strip sandbox. Only an exec failure or a
/// non-zero exit means "absent"; any other launch error is a real sandbox fault.
fn tool_available(spec: SandboxSpec, tool: &str) -> Result<bool, Error> {
    match spawn_command_streaming(spec, Command::new(tool).arg("--version"), Discard, Discard) {
        Ok(status) => Ok(status.success()),
        Err(e) if launch_error_means_absent(&e) => Ok(false),
        Err(e) => Err(Error::SandboxLaunch(e)),
    }
}

fn launch_error_means_absent(e: &pkg_sandbox::Error) -> bool {
    match e {
        pkg_sandbox::Error::Spawn(io) => matches!(
            io.raw_os_error(),
            Some(libc::ENOENT | libc::EACCES | libc::ENOEXEC | libc::ENOTDIR)
        ),
        _ => false,
    }
}

/// Sink that drops everything; used for the tool availability probes.
struct Discard;

impl Write for Discard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_failure_means_tool_absent() {
        for errno in [libc::ENOENT, libc::EACCES, libc::ENOEXEC, libc::ENOTDIR] {
            let e = pkg_sandbox::Error::Spawn(io::Error::from_raw_os_error(errno));
            assert!(launch_error_means_absent(&e), "errno {errno}");
        }
    }

    #[test]
    fn sandbox_fault_is_not_tool_absent() {
        let cases = [
            pkg_sandbox::Error::Spawn(io::Error::from_raw_os_error(libc::EIO)),
            pkg_sandbox::Error::Spawn(io::Error::from_raw_os_error(libc::ENOSPC)),
            pkg_sandbox::Error::PivotScratch(io::Error::from_raw_os_error(libc::ENOENT)),
            pkg_sandbox::Error::UsernsSetup(io::Error::from_raw_os_error(libc::EPERM)),
            pkg_sandbox::Error::NewuidmapUnavailable,
            pkg_sandbox::Error::SandboxSetup {
                step: "landlock",
                path: None,
                source: io::Error::from_raw_os_error(libc::ENOENT),
            },
        ];
        for e in cases {
            assert!(!launch_error_means_absent(&e), "{e:?}");
        }
    }

    #[test]
    fn tool_available_propagates_a_scratch_fault() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"").unwrap();
        let spec = strip_sandbox_spec(
            Path::new("/build"),
            &None,
            &[],
            &Some(dir.path().to_path_buf()),
            &Some(file.join("scratch")),
            Duration::from_secs(5),
            &None,
            &crate::uid::current_user_identity(),
        );
        match tool_available(spec, EU_STRIP) {
            Err(Error::SandboxLaunch(e)) => assert!(!launch_error_means_absent(&e), "{e:?}"),
            other => panic!("expected SandboxLaunch, got {other:?}"),
        }
    }
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o755,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    #[test]
    fn strip_policy_defaults_off() {
        assert_eq!(StripPolicy::default(), StripPolicy::Off);
    }

    #[test]
    fn strip_policy_is_on_and_requires_tool() {
        assert!(!StripPolicy::Off.is_on());
        assert!(StripPolicy::Separate.is_on());
        assert!(StripPolicy::SeparateRequired.is_on());

        assert!(!StripPolicy::Off.requires_tool());
        assert!(!StripPolicy::Separate.requires_tool());
        assert!(StripPolicy::SeparateRequired.requires_tool());
    }

    #[test]
    fn apply_build_ids_stamps_only_matching_regular_files() {
        let mut files = vec![
            reg("/usr/bin/foo"),
            reg("/usr/bin/bar"),
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/bin/baz".into(),
                target: "foo".into(),
                uid: 0,
                gid: 0,
            }),
            FileEntry::Directory(DirectoryEntry {
                path: "/usr/bin".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
        ];
        let mut map = BTreeMap::new();
        map.insert("/usr/bin/foo".to_string(), "abcd1234".to_string());
        map.insert("/usr/bin/baz".to_string(), "ffff".to_string());

        apply_build_ids(&mut files, &map);

        match &files[0] {
            FileEntry::Regular(r) => assert_eq!(r.build_id.as_deref(), Some("abcd1234")),
            _ => panic!(),
        }
        match &files[1] {
            FileEntry::Regular(r) => assert_eq!(r.build_id, None),
            _ => panic!(),
        }
        assert!(matches!(&files[2], FileEntry::Symlink(_)));
    }

    #[test]
    fn strip_staging_on_empty_tree_is_noop() {
        let staging = tempfile::tempdir().unwrap();
        let step = strip_staging(
            staging.path(),
            staging.path(),
            None,
            &[],
            None,
            None,
            staging.path(),
            Duration::from_secs(60),
            None,
            false,
            None,
            None,
        )
        .unwrap();
        assert!(step.build_ids.is_empty());
        assert!(step.warnings.is_empty());
    }

    #[test]
    fn strip_staging_empty_tree_with_debugsrc_is_noop() {
        // An empty staging tree short-circuits before any tool runs, so a
        // debugsrc request must not perturb the no-op result (or crash).
        let staging = tempfile::tempdir().unwrap();
        let req = DebugsrcRequest { name: "p".into(), version: "1".into(), required: true };
        let step = strip_staging(
            staging.path(),
            staging.path(),
            None,
            &[],
            None,
            None,
            staging.path(),
            Duration::from_secs(60),
            None,
            true,
            Some(&req),
            None,
        )
        .unwrap();
        assert!(step.build_ids.is_empty());
        assert!(step.warnings.is_empty());
    }

    #[test]
    fn debugsrc_request_fields() {
        let req = DebugsrcRequest { name: "bc".into(), version: "1.08.2".into(), required: false };
        assert_eq!(req.name, "bc");
        assert_eq!(req.version, "1.08.2");
        assert!(!req.required);
    }

    #[test]
    fn capture_sink_accumulates_bytes_and_reports_full_length() {
        // CaptureSink must append every byte to the shared buffer and
        // report the full chunk length. Pins the Ok(0)/Ok(1) body
        // replacement.
        use std::io::Write;
        let buf = Arc::new(Mutex::new(Vec::new()));
        let mut sink = CaptureSink(Arc::clone(&buf));
        assert_eq!(sink.write(b"out").unwrap(), 3);
        assert_eq!(sink.write(b"err").unwrap(), 3);
        sink.flush().unwrap();
        drop(sink);
        assert_eq!(buf.lock().unwrap().clone(), b"outerr".to_vec());
    }

    #[test]
    fn discard_sink_reports_full_length() {
        // Discard keeps nothing but must report the full chunk length
        // so callers' write loops terminate. Pins the Ok(0)/Ok(1) body
        // replacement.
        use std::io::Write;
        let mut sink = Discard;
        assert_eq!(sink.write(b"abcde").unwrap(), 5);
        sink.flush().unwrap();
    }
}
