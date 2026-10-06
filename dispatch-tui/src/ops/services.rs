//! Unit and socket status for the deployment's daemons.
//!
//! Two independent questions, because they fail independently. systemd says
//! whether a unit is running; only connecting says whether the socket its
//! clients actually use is accepting. A unit reported active whose socket
//! refuses a connection is the failure worth catching, and neither source
//! alone can see it.

use crate::error::Error;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Units are discovered by this `Description=` prefix rather than listed
/// here. The scripts this tool replaces each carried their own list of unit
/// names and each went stale; a prefix scan picks up a new daemon the day
/// it is installed and drops one the day it is removed.
const MARKER: &str = "Ur Project";

const PROPERTIES: &str = "Id,Description,LoadState,ActiveState,SubState,\
                          ActiveEnterTimestampMonotonic,MainPID,NRestarts,Result,\
                          ConditionResult,Type,UnitFileState,ExecStart,User,Group";

/// Binaries this workspace builds that answer `--version` and exit at once.
/// Nothing else is executed to learn its version: a binary that ignores the
/// flag would do real work, possibly as root, outside its unit's sandbox.
const VERSIONED: &[&str] = &[
    "bump-watcher", "cve-api", "cve-mcp", "cve-watcher", "designer", "designer-api",
    "designer-mcp", "dispatch", "dispatch-cli", "dispatch-repo-mirror", "dispatch-web",
    "license-api", "license-mcp", "license-opinion", "malware-api", "malware-mcp", "pkg",
    "upstream-resolver-api", "upstream-resolver-mcp", "upstream-watcher",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub id: String,
    pub description: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub result: String,
    pub pid: u32,
    pub restarts: u32,
    /// Microseconds since boot at which the unit last became active. 0 when
    /// it never has.
    pub active_since_us: u64,
    /// Whether the last start attempt passed the unit's `Condition*=`
    /// checks. `false` means systemd skipped it rather than running it.
    pub condition_met: bool,
    /// A service's `Type=`. Empty for a timer.
    pub service_type: String,
    /// `enabled`, `disabled`, `static`, ... as the unit file is installed.
    pub file_state: String,
    /// The binary `ExecStart=` names. Empty for a timer.
    pub exec_path: String,
    /// The unit's `User=` / `Group=`; a version query runs as them.
    pub user: String,
    pub group: String,
    /// Filled by [`survey`], not by parsing: it runs binaries.
    pub build: Build,
}

/// Which build a unit runs, against which build is installed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Build {
    /// What the running process's own image reports. `None` when nothing
    /// is running, or its image could not be read -- /proc/<pid>/exe is
    /// readable only as root or as the unit's user.
    pub running: Option<String>,
    /// What the binary on disk reports now.
    pub installed: Option<String>,
    /// The running image has been replaced or removed on disk since it
    /// started. A reinstall of the same build does this too, so on its own
    /// it is a note, not a pending restart.
    pub replaced: bool,
}

/// How much the version column knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certainty {
    /// Read from the running image, and matching what is installed.
    Running,
    /// Read from the running image, and not what is installed.
    Stale,
    /// Nothing running; this is what a start would run.
    Installed,
    /// Running, but its image could not be asked; this is only what is
    /// installed now, so it is shown with a `?`.
    Unconfirmed,
    Unknown,
}

impl Build {
    /// A newer or older build is installed than the one running: a deploy
    /// that is waiting on a restart.
    pub fn stale(&self) -> bool {
        matches!((&self.running, &self.installed), (Some(r), Some(i)) if r != i)
    }
}

impl Unit {
    /// The one version worth a column, and how far to trust it.
    pub fn version(&self) -> (String, Certainty) {
        match (&self.build.running, &self.build.installed) {
            (Some(r), _) if self.build.stale() => (r.clone(), Certainty::Stale),
            (Some(r), _) => (r.clone(), Certainty::Running),
            (None, Some(i)) if self.pid == 0 => (i.clone(), Certainty::Installed),
            (None, Some(i)) => (format!("{i}?"), Certainty::Unconfirmed),
            (None, None) => (if self.pid == 0 { "-" } else { "?" }.to_string(), Certainty::Unknown),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    /// Active but not running: a oneshot that completed. Normal.
    Exited,
    /// A `Type=oneshot` job doing its work. systemd calls this activating
    /// for however long the job takes, which for an hours-long one reads as
    /// a daemon stuck on startup.
    Working,
    /// A timer armed and counting down. Its service is idle by design.
    Waiting,
    /// A timer that is installed but not enabled, so nothing will fire it.
    Disabled,
    Failed,
    Inactive,
    Starting,
    Stopping,
    Unknown,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            State::Running => "running",
            State::Exited => "exited",
            State::Working => "working",
            State::Waiting => "waiting",
            State::Disabled => "disabled",
            State::Failed => "failed",
            State::Inactive => "inactive",
            State::Starting => "starting",
            State::Stopping => "stopping",
            State::Unknown => "?",
        }
    }
}

impl Unit {
    /// A timer rather than a service.
    pub fn is_timer(&self) -> bool {
        self.id.ends_with(".timer")
    }

    pub fn state(&self) -> State {
        if self.is_timer() {
            return match (self.active.as_str(), self.file_state.as_str()) {
                ("active", _) => State::Waiting,
                ("failed", _) => State::Failed,
                (_, "disabled") => State::Disabled,
                _ => State::Inactive,
            };
        }
        match (self.active.as_str(), self.sub.as_str()) {
            ("active", "running") => State::Running,
            // A `Type=oneshot` provisioning unit sits at active/exited for
            // the life of the boot. That is success, not a stopped daemon.
            ("active", _) => State::Exited,
            ("failed", _) => State::Failed,
            ("inactive", _) => State::Inactive,
            // A oneshot is "activating" for its whole run, which can be
            // hours for a mirror push. That is the job working, not a
            // daemon failing to come up.
            ("activating", _) if self.service_type == "oneshot" => State::Working,
            ("activating", _) => State::Starting,
            ("deactivating", _) => State::Stopping,
            _ => State::Unknown,
        }
    }

    /// A failure latched from an earlier run, whose last start systemd
    /// skipped because a `Condition*=` was not met.
    ///
    /// A first-run provisioning oneshot guarded by
    /// `ConditionPathExists=!...` sits here forever once the thing it
    /// creates exists: it never runs again, so nothing ever clears the
    /// failed state. Reporting that identically to a daemon that just died
    /// puts a permanent red row on the screen, and a permanent red row is
    /// one everybody learns to ignore -- taking the genuinely dead daemon
    /// down with it.
    pub fn latched_failure(&self) -> bool {
        self.state() == State::Failed && !self.condition_met
    }

    /// Short name, without the `.service`. A timer keeps its suffix, so a
    /// timer and the service it starts do not show as the same row.
    pub fn short(&self) -> &str {
        self.id.strip_suffix(".service").unwrap_or(&self.id)
    }

    /// How long it has been active, given the host's uptime in seconds.
    pub fn uptime(&self, host_uptime_s: u64) -> Option<Duration> {
        if self.active_since_us == 0 {
            return None;
        }
        let since_s = self.active_since_us / 1_000_000;
        host_uptime_s.checked_sub(since_s).map(Duration::from_secs)
    }
}

/// Where a daemon's socket lives. `deploy_env` documents both homes: the
/// shared runtime directory, and a per-daemon directory used when the
/// socket grants a client group through `SocketGroup=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Home {
    Runtime,
    Client,
}

/// One path a daemon might be listening on, and whether it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub home: Home,
    pub path: PathBuf,
    pub reachable: bool,
    /// Why the connection failed, when it did.
    pub error: Option<String>,
}

/// One daemon's sockets, across both homes.
///
/// Both are probed, and a daemon counts as reachable if either answers.
/// Checking only the shared runtime directory reported four healthy
/// daemons here as refused: they had moved to their own group-scoped
/// directories and left their old socket files behind. "Down" when a
/// daemon is fine is the worst answer this tab can give -- it sends an
/// operator to restart something that is working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub name: String,
    pub endpoints: Vec<Endpoint>,
}

impl Socket {
    pub fn reachable(&self) -> bool {
        self.endpoints.iter().any(|e| e.reachable)
    }

    /// The path a client should use: whichever one answers.
    pub fn live(&self) -> Option<&Endpoint> {
        self.endpoints.iter().find(|e| e.reachable)
    }

    /// Socket files that refuse while another endpoint answers. Orphans
    /// from an earlier layout, not an outage -- but worth naming, because
    /// a client configured with the old path fails against a healthy
    /// daemon and the error says only "connection refused".
    pub fn stale(&self) -> Vec<&Endpoint> {
        if !self.reachable() {
            return Vec::new();
        }
        self.endpoints.iter().filter(|e| !e.reachable).collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub units: Vec<Unit>,
    pub sockets: Vec<Socket>,
    /// Host uptime in seconds, the reference for every unit's uptime.
    pub host_uptime_s: u64,
    /// Set when systemd could not be consulted at all. The socket probes
    /// still ran, so the report is degraded rather than empty.
    pub systemd_error: Option<String>,
}

impl Report {
    /// Units failed right now, excluding failures latched from a run that
    /// systemd will not repeat.
    pub fn failed(&self) -> usize {
        self.units
            .iter()
            .filter(|u| u.state() == State::Failed && !u.latched_failure())
            .count()
    }

    pub fn latched(&self) -> usize {
        self.units.iter().filter(|u| u.latched_failure()).count()
    }

    /// Daemons nothing can reach on any path.
    pub fn unreachable(&self) -> usize {
        self.sockets.iter().filter(|s| !s.reachable()).count()
    }

    /// Socket files left behind by a daemon that now listens elsewhere.
    pub fn stale(&self) -> usize {
        self.sockets.iter().map(|s| s.stale().len()).sum()
    }

    /// Units running a build other than the one installed.
    pub fn restart_pending(&self) -> usize {
        self.units.iter().filter(|u| u.build.stale()).count()
    }
}

/// Units and sockets, together.
///
/// A systemd failure does not fail the whole call: the socket probes are
/// the half that does not depend on systemd, and they are the half that
/// answers "can a client reach this right now".
pub fn survey(layout: &deploy_env::Layout) -> Report {
    let (units, systemd_error) = match units() {
        Ok(mut u) => {
            for unit in &mut u {
                unit.build = build_of(unit);
            }
            (u, None)
        }
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let names: Vec<String> = units.iter().map(|u| u.short().to_string()).collect();
    Report {
        sockets: sockets(layout, &names),
        units,
        host_uptime_s: host_uptime().unwrap_or(0),
        systemd_error,
    }
}

/// Every unit whose description marks it as this project's.
pub fn units() -> Result<Vec<Unit>, Error> {
    let ids = discover()?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut args: Vec<String> = ids;
    args.push(format!("--property={PROPERTIES}"));
    args.push("--no-pager".to_string());
    let mut units = parse_show(&systemctl(&args)?);
    units.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(units)
}

/// A glob only matches units systemd holds in memory, and a stopped unit
/// nothing references is unloaded: it vanished from the list and could not
/// be started again from here. Naming every installed unit file loads it.
fn discover() -> Result<Vec<String>, Error> {
    let mut args = vec!["*.service".to_string(), "*.timer".to_string()];
    args.extend(parse_unit_files(&list_unit_files()?));
    args.push("--property=Id,Description".to_string());
    args.push("--no-pager".to_string());
    let mut ids: Vec<String> = parse_show(&systemctl(&args)?)
        .into_iter()
        .filter(|u| u.description.starts_with(MARKER))
        .map(|u| u.id)
        .collect();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

fn list_unit_files() -> Result<String, Error> {
    let out = Command::new("systemctl")
        .args([
            "list-unit-files",
            "--type=service,timer",
            "--no-legend",
            "--no-pager",
            "--plain",
        ])
        .output()
        .map_err(|e| Error::io(Path::new("systemctl"), e))?;
    if !out.status.success() {
        return Err(Error::refused(format!(
            "systemctl list-unit-files failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Unit names from `systemctl list-unit-files`, less templates: `foo@.service`
/// is not a unit `show` can load.
pub fn parse_unit_files(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|n| !n.contains("@."))
        .map(str::to_string)
        .collect()
}

fn systemctl(args: &[String]) -> Result<String, Error> {
    let out = Command::new("systemctl")
        .arg("show")
        .args(args)
        .output()
        .map_err(|e| Error::io(Path::new("systemctl"), e))?;
    if !out.status.success() {
        return Err(Error::refused(format!(
            "systemctl show failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parse `systemctl show`: blank-line separated blocks of `Key=Value`.
///
/// A block is delimited by the blank line, not by field order: systemd
/// emits properties in its own order and does not promise `Id` comes
/// first, so every line of a block is buffered and the unit is built when
/// the block ends. Reading forward from `Id` instead silently dropped
/// whatever preceded it, which showed up as a unit in state "?".
///
/// Values are taken verbatim to the end of the line -- a Description
/// contains `=` and splitting on every one would truncate it.
pub fn parse_show(out: &str) -> Vec<Unit> {
    let mut units = Vec::new();
    let mut block: Vec<(&str, &str)> = Vec::new();
    for line in out.lines() {
        if line.trim().is_empty() {
            if let Some(u) = build(&block) {
                units.push(u);
            }
            block.clear();
            continue;
        }
        if let Some(kv) = line.split_once('=') {
            block.push(kv);
        }
    }
    if let Some(u) = build(&block) {
        units.push(u);
    }
    units
}

/// One block into a `Unit`, or `None` when it names no unit.
fn build(block: &[(&str, &str)]) -> Option<Unit> {
    // Description is the unit author's free text, drawn on the console.
    let get = |k: &str| {
        crate::style::plain(
            block
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| *v)
                .unwrap_or_default(),
        )
    };
    let id = get("Id");
    if id.is_empty() {
        return None;
    }
    Some(Unit {
        id,
        description: get("Description"),
        load: get("LoadState"),
        active: get("ActiveState"),
        sub: get("SubState"),
        result: get("Result"),
        pid: get("MainPID").parse().unwrap_or(0),
        restarts: get("NRestarts").parse().unwrap_or(0),
        active_since_us: get("ActiveEnterTimestampMonotonic").parse().unwrap_or(0),
        condition_met: get("ConditionResult") != "no",
        service_type: get("Type"),
        file_state: get("UnitFileState"),
        exec_path: exec_path(&get("ExecStart")).to_string(),
        user: get("User"),
        group: get("Group"),
        build: Build::default(),
    })
}

/// `{ path=/usr/bin/dispatch ; argv[]=/usr/bin/dispatch serve ; ... }` to
/// `/usr/bin/dispatch`.
fn exec_path(exec_start: &str) -> &str {
    exec_start
        .split_once("path=")
        .map(|(_, rest)| rest.split([' ', ';']).next().unwrap_or_default())
        .unwrap_or_default()
}

/// The running build and the installed one, each asked with `--version` --
/// only for a [`VERSIONED`] binary, as the unit's own user, in its own
/// process group.
///
/// The running one is asked through /proc/<pid>/exe, which executes the
/// process's own image even after a deploy has replaced or deleted the
/// file it was started from. Version strings are packed into a binary's
/// read-only data with no delimiter around them, so asking the image is
/// the only reliable way to read one back out.
pub fn build_of(unit: &Unit) -> Build {
    if unit.exec_path.is_empty() {
        return Build::default();
    }
    let name = Path::new(&unit.exec_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let queried = VERSIONED.contains(&name.as_str());
    let who = RunAs::of(unit);
    let ask = |exe: &Path| if queried { ask_version(exe, &name, &who) } else { None };
    let installed = ask(Path::new(&unit.exec_path));
    if unit.pid == 0 {
        return Build {
            installed,
            ..Build::default()
        };
    }
    let image = PathBuf::from(format!("/proc/{}/exe", unit.pid));
    let replaced = std::fs::read_link(&image)
        .map(|t| t.to_string_lossy().ends_with(" (deleted)"))
        .unwrap_or(false);
    Build {
        running: ask(&image),
        installed,
        replaced,
    }
}

/// Long enough for a cold binary on a busy build host, short enough that a
/// binary which ignores the flag and starts serving cannot hang the tab.
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);

/// Who a version query runs as: the unit's own user and group when this
/// console is root and the unit names them, else unchanged.
struct RunAs {
    ids: Option<(libc::uid_t, libc::gid_t)>,
}

impl RunAs {
    fn of(unit: &Unit) -> RunAs {
        if !rustix::process::geteuid().is_root() || unit.user.is_empty() {
            return RunAs { ids: None };
        }
        let ids = user_ids(&unit.user).map(|(uid, gid)| {
            (uid, if unit.group.is_empty() { Some(gid) } else { group_id(&unit.group) }.unwrap_or(gid))
        });
        RunAs { ids }
    }
}

#[allow(unsafe_code)]
fn user_ids(name: &str) -> Option<(libc::uid_t, libc::gid_t)> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: c is NUL-terminated; the returned record is read before any
    // other passwd call on this thread could overwrite it.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    (!pw.is_null()).then(|| unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
}

#[allow(unsafe_code)]
fn group_id(name: &str) -> Option<libc::gid_t> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: as in user_ids.
    let gr = unsafe { libc::getgrnam(c.as_ptr()) };
    (!gr.is_null()).then(|| unsafe { (*gr).gr_gid })
}

fn ask_version(exe: &Path, name: &str, who: &RunAs) -> Option<String> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(exe);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        // Its own process group, so a timeout reaches anything it forked.
        .process_group(0);
    if let Some((uid, gid)) = who.ids {
        // std also drops root's supplementary groups when it changes uid.
        cmd.uid(uid).gid(gid);
    }
    let mut child = cmd.spawn().ok()?;
    // Drained while the child runs: one that fills the pipe before exiting
    // would otherwise block until the timeout. Capped, then dropped, so a
    // flood ends in EPIPE rather than memory.
    let stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(VERSION_OUTPUT_CAP).read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let deadline = Instant::now() + VERSION_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => {
                // The child leads its own group (process_group(0)) and is not
                // yet reaped, so the group id is still ours to signal.
                if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                }
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let out = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()?;
    parse_version(&String::from_utf8_lossy(&out), name)
}

const VERSION_OUTPUT_CAP: u64 = 1 << 20;

/// `dispatch 0.0.44-13-ge0850e87` to `0.0.44-13-ge0850e87`, and nothing
/// for anything else. A binary without the flag prints usage or an
/// "unknown flag" line instead, and that must not show up as a version.
pub fn parse_version(stdout: &str, name: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let v = line.strip_prefix(name)?.strip_prefix(' ')?;
    if v.is_empty() || v.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(v.to_string())
}

/// Every daemon socket this deployment could have, probed in both homes.
///
/// Candidates come from two places so neither can hide a daemon: the
/// socket files actually present in the runtime directory, and the name of
/// every unit systemd reports. A daemon that has moved entirely to its
/// client directory has no file in the runtime directory at all, and would
/// be invisible to a listing of that directory alone.
pub fn sockets(layout: &deploy_env::Layout, unit_names: &[String]) -> Vec<Socket> {
    let mut names: Vec<String> = unit_names.to_vec();
    if let Some(dir) = layout.socket("any").parent() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.filter_map(Result::ok) {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "sock") {
                    if let Some(n) = p.file_stem() {
                        names.push(n.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    names.sort();
    names.dedup();

    let mut out: Vec<Socket> = names
        .into_iter()
        .map(|name| {
            let endpoints = [
                (Home::Runtime, layout.socket(&name)),
                (Home::Client, layout.client_socket(&name)),
            ]
            .into_iter()
            .filter(|(_, p)| p.exists())
            .map(|(home, p)| probe(home, &p))
            .collect();
            Socket { name, endpoints }
        })
        // A unit with no socket file in either home is not a socket daemon;
        // it belongs in the units list only.
        .filter(|s| !s.endpoints.is_empty())
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Connect and hang up. The inode existing proves nothing -- a daemon that
/// has moved or died can leave a socket file that refuses every
/// connection, and from `ls` that is indistinguishable from a healthy one.
fn probe(home: Home, path: &Path) -> Endpoint {
    match UnixStream::connect(path) {
        Ok(s) => {
            drop(s);
            Endpoint {
                home,
                path: path.to_path_buf(),
                reachable: true,
                error: None,
            }
        }
        Err(e) => Endpoint {
            home,
            path: path.to_path_buf(),
            reachable: false,
            error: Some(e.to_string()),
        },
    }
}

fn host_uptime() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    raw.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|v| v as u64)
}

/// `5d 3h`, `12m`, `40s` -- two units at most, largest first.
pub fn human_uptime(d: Duration) -> String {
    let s = d.as_secs();
    let (days, rem) = (s / 86_400, s % 86_400);
    let (hours, rem) = (rem / 3_600, rem % 3_600);
    let (mins, secs) = (rem / 60, rem % 60);
    if days > 0 {
        return format!("{days}d {hours}h");
    }
    if hours > 0 {
        return format!("{hours}h {mins}m");
    }
    if mins > 0 {
        return format!("{mins}m {secs}s");
    }
    format!("{secs}s")
}

/// What the services tab may ask systemd to do to a unit. Exactly the verbs
/// `contrib/polkit-1/rules.d/50-dispatch-tui.rules` grants the `dispatch`
/// account; anything wider would work as root and be refused as dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Start,
    Stop,
    Restart,
}

impl Verb {
    pub fn word(self) -> &'static str {
        match self {
            Verb::Start => "start",
            Verb::Stop => "stop",
            Verb::Restart => "restart",
        }
    }
}

/// The `systemctl` argv for one control request, or a refusal for a unit
/// that is not this project's.
///
/// `--no-block` because a oneshot's start job lasts as long as the job does
/// -- hours, for a mirror push -- and the console must not freeze for it;
/// the next survey shows the unit starting or stopping instead.
/// `--no-ask-password` because the terminal is in raw mode: a password
/// agent prompting on it would scramble the screen and wait forever.
pub fn control_args(verb: Verb, unit: &Unit) -> Result<Vec<String>, Error> {
    if !unit.description.starts_with(MARKER) {
        return Err(Error::refused(format!(
            "{} is not an {MARKER} unit; this console controls only its own",
            unit.id
        )));
    }
    Ok(vec![
        "--no-ask-password".to_string(),
        "--no-block".to_string(),
        verb.word().to_string(),
        unit.id.clone(),
    ])
}

/// Queue a start, stop or restart. As root this is plain systemctl; as the
/// `dispatch` account it goes through polkit and the rules file above.
pub fn control(verb: Verb, unit: &Unit) -> Result<(), Error> {
    let out = Command::new("systemctl")
        .args(control_args(verb, unit)?)
        .output()
        .map_err(|e| Error::io(Path::new("systemctl"), e))?;
    if out.status.success() {
        return Ok(());
    }
    Err(Error::refused(control_failure(
        verb,
        unit,
        String::from_utf8_lossy(&out.stderr).trim(),
    )))
}

/// systemctl's own words, plus the remedy when polkit said no. "Interactive
/// authentication required" names neither the rules file nor the account
/// it grants, which is the whole of what the operator needs to know.
pub fn control_failure(verb: Verb, unit: &Unit, stderr: &str) -> String {
    let mut msg = format!("{} {}: {stderr}", verb.word(), unit.id);
    if stderr.contains("authentication required") || stderr.contains("Access denied") {
        msg.push_str(
            " -- polkit grants this to root and the dispatch account only \
             (sudo -u dispatch dispatch-tui), and only with \
             /usr/share/polkit-1/rules.d/50-dispatch-tui.rules installed",
        );
    }
    msg
}
