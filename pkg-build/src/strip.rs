//! Debug-symbol stripping, run between the install phase and the staging
//! walk. ELF binaries are stripped and their debug data separated into
//! `/usr/lib/debug` (see `docs/design/debuginfo.md`). The build-id is read
//! host-side via `pkg-strip`; the actual eu-strip separation runs IN the
//! build sandbox against the buildroot's toolchain.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkg_format::FileEntry;
use pkg_sandbox::{
    Command, FsAccess, FsRule, NetMode, SandboxSpec, SyscallProfile, UidMap,
    spawn_command_streaming,
};
use pkg_strip::{Separator, StripConfig};

use crate::error::Error;
use crate::run::translate_to_in_sandbox;
use crate::uid::current_user_to_root;

/// Absolute path of eu-strip inside the buildroot. elfutils installs here.
const EU_STRIP: &str = "/usr/bin/eu-strip";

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
    /// True when the strip pass runs at all (either `Separate` variant).
    pub fn is_on(self) -> bool {
        !matches!(self, StripPolicy::Off)
    }

    /// True when a missing eu-strip must hard-fail the build.
    pub fn requires_tool(self) -> bool {
        matches!(self, StripPolicy::SeparateRequired)
    }
}

/// Outcome of the strip pass: build-ids to stamp onto the walked file
/// entries, plus any soft warnings for the build log.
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
    timeout: Duration,
    hostname: Option<&str>,
    require_tool: bool,
) -> Result<StripStep, Error> {
    let entries = pkg_strip::scan(staging_host).map_err(Error::Strip)?;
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
        timeout,
        hostname: hostname.map(str::to_string),
        uid_map,
        captured: Arc::new(Mutex::new(Vec::new())),
    };

    if !sep.eu_strip_available() {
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

    let outcome = pkg_strip::strip_entries(staging_host, &entries, &sep, &StripConfig::default())
        .map_err(Error::Strip)?;
    for w in outcome.warnings {
        step.warnings.push(format!("strip: {}: {}", w.install_path, w.message));
    }
    Ok(step)
}

/// Stamp scanned build-ids onto the matching regular-file entries.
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
    timeout: Duration,
    hostname: Option<String>,
    uid_map: UidMap,
    captured: Arc<Mutex<Vec<u8>>>,
}

impl SandboxEuStrip {
    fn spec(&self) -> SandboxSpec {
        SandboxSpec {
            fs_allow: vec![
                FsRule::new("/usr", FsAccess::RX),
                FsRule::new("/etc", FsAccess::RO),
                FsRule::new("/proc", FsAccess::RW),
                FsRule::new("/dev", FsAccess::RW),
                FsRule::new("/tmp", FsAccess::RW),
                FsRule::new(&self.staging_in_sandbox, FsAccess::RW),
            ],
            syscall_allow: SyscallProfile::Build,
            net: NetMode::None,
            uid_map: self.uid_map.clone(),
            working_dir: self.staging_in_sandbox.clone(),
            env: self.env.clone(),
            timeout: self.timeout,
            hostname: self.hostname.clone(),
            sysroot: self.sysroot.clone(),
            work_dir: self.work_dir.clone(),
        }
    }

    fn eu_strip_available(&self) -> bool {
        let cmd = Command::new(EU_STRIP).arg("--version");
        match spawn_command_streaming(self.spec(), cmd, Discard, Discard) {
            Ok(status) => status.success(),
            // A launch error (binary absent, exec failure) means unavailable;
            // a genuine sandbox-setup error would already have failed a phase.
            Err(_) => false,
        }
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

/// Sink that accumulates child output into a shared buffer.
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

/// Sink that drops everything; used for the eu-strip availability probe.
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
        // A path that is present as a symlink, not a regular file: ignored.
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
        // Symlink is untouched (no build_id field exists on it).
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
            Duration::from_secs(60),
            None,
            false,
        )
        .unwrap();
        assert!(step.build_ids.is_empty());
        assert!(step.warnings.is_empty());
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
