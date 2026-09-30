//! deploy-env -- the compiled-in FHS layout of the Ur Project producer stack.
//!
//! There is no configurable data root. Every path the stack touches is a
//! constant below, and [`Layout`] is the only thing that joins them. Binaries
//! and units agree by construction rather than by each hand-joining a string.
//!
//! The contract is `docs/design/deployment-layout.md`. The short version:
//! `/etc/dispatcher` is operator-owned and the daemon never writes it;
//! `/var/lib/dispatcher` is daemon-owned and durable; `/var/cache/dispatcher`
//! is daemon-owned and regenerable; `/run/dispatcher` holds sockets and dies
//! at reboot.
//!
//! Except [`perf_log`], the crate is pure path arithmetic: no I/O, no environment,
//! no validation, std-only.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::{Path, PathBuf};

/// Operator-owned configuration. Read-only to every daemon.
pub const SYSCONFDIR: &str = "/etc/dispatcher";
/// Durable daemon-owned state: repo, catalog, recipes, keys, journals.
pub const STATEDIR: &str = "/var/lib/dispatcher";
/// Regenerable daemon-owned state: build trees, source cache. Safe to wipe.
pub const CACHEDIR: &str = "/var/cache/dispatcher";
/// Per-job build logs. The journal carries everything else.
pub const LOGDIR: &str = "/var/log/dispatcher";
/// Sockets. Created and torn down by `RuntimeDirectory=` on every start.
pub const RUNTIMEDIR: &str = "/run/dispatcher";
/// Parent of the per-daemon socket directories in [`Layout::client_socket`].
pub const RUNDIR: &str = "/run";
/// Default config, copied into [`SYSCONFDIR`] by tmpfiles when absent.
pub const FACTORYDIR: &str = "/usr/share/factory/etc/dispatcher";
/// The `pkg` client's trust anchors, installed by the base system. A
/// federated repo's pinned root is already here as `<name>.root.json`
/// (lowercased), which is where provisioning should take it from -- fetching
/// it from the peer would pin a root over the very channel it exists to
/// authenticate.
pub const PKG_TRUSTDIR: &str = "/etc/pkg";
/// Read-only package data: the default probe policy, the recipe schema.
pub const PKGDATADIR: &str = "/usr/share/dispatcher";

/// Out-of-band sink for timing/performance lines. When set to a file path,
/// `perf_log` appends there; when unset (the default), perf lines are
/// dropped so the journal and build logs carry operational errors only.
pub const PERF_LOG_VAR: &str = "UR_PERF_LOG";

/// Append a timing/performance line to the file named by `UR_PERF_LOG`.
///
/// Unset (default) -> the line is dropped: timing never reaches stderr/the
/// journal, leaving it for actual errors. Set to a path -> the line is
/// appended, prefixed with UNIX-epoch milliseconds for correlation. `line`
/// has no trailing newline. Any I/O failure is swallowed -- perf logging is
/// best-effort and must never perturb a daemon or a build.
pub fn perf_log(line: &str) {
    let Some(path) = std::env::var_os(PERF_LOG_VAR) else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{ms} {line}");
    }
}

/// Every path the producer stack reads or writes.
///
/// [`Layout::system`] is the installed system and is what every daemon uses.
/// [`Layout::under`] re-roots the whole tree under a prefix; that exists for
/// the integration suites, which spawn real binaries and must not touch the
/// host's `/etc` or `/var`. Nothing in a deployed system constructs the
/// prefixed form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layout {
    prefix: Option<PathBuf>,
}

impl Layout {
    /// The installed system: paths are the constants above, verbatim.
    pub fn system() -> Self {
        Layout { prefix: None }
    }

    /// Re-root every path under `prefix`. Test harnesses only.
    pub fn under(prefix: impl Into<PathBuf>) -> Self {
        Layout {
            prefix: Some(prefix.into()),
        }
    }

    /// Build from a hidden `--root` argument: `None` is the real system.
    pub fn from_root_arg(root: Option<PathBuf>) -> Self {
        match root {
            Some(p) => Layout::under(p),
            None => Layout::system(),
        }
    }

    /// The test prefix, if this layout has one. `None` is the real system.
    pub fn prefix(&self) -> Option<&Path> {
        self.prefix.as_deref()
    }

    fn at(&self, abs: &str) -> PathBuf {
        match &self.prefix {
            None => PathBuf::from(abs),
            Some(p) => p.join(abs.trim_start_matches('/')),
        }
    }

    /// Operator-owned config dir: `/etc/dispatcher`.
    pub fn sysconf(&self) -> PathBuf {
        self.at(SYSCONFDIR)
    }

    /// A config file: `/etc/dispatcher/<file>` (e.g. `dispatch.toml`).
    pub fn config_file(&self, file: &str) -> PathBuf {
        self.sysconf().join(file)
    }

    /// The base system's trust anchor for `repo`, by the `pkg` client's
    /// lowercased naming (`Base` -> `/etc/pkg/base.root.json`). `repo` must be
    /// a bare name: it is not validated, so a `/` or `..` escapes `/etc/pkg`.
    pub fn pkg_trust_root(&self, repo: &str) -> PathBuf {
        self.at(PKG_TRUSTDIR)
            .join(format!("{}.root.json", repo.to_lowercase()))
    }

    /// The factory copy of a config file, which tmpfiles seeds `/etc` from.
    pub fn factory_file(&self, file: &str) -> PathBuf {
        self.at(FACTORYDIR).join(file)
    }

    /// Read-only package data: `/usr/share/dispatcher/<file>`.
    pub fn pkgdata(&self, file: &str) -> PathBuf {
        self.at(PKGDATADIR).join(file)
    }

    /// Durable state root: `/var/lib/dispatcher`.
    pub fn statedir(&self) -> PathBuf {
        self.at(STATEDIR)
    }

    /// The machine-written topology: `/var/lib/dispatcher/topology.toml`.
    ///
    /// The one file the daemon persists. Registries and stage repos live
    /// here rather than in `/etc` because the layout API rewrites them at
    /// runtime; see `docs/design/topology-store.md`.
    pub fn topology(&self) -> PathBuf {
        self.statedir().join("topology.toml")
    }

    /// Daemon runtime state: `/var/lib/dispatcher/state` (SQLite journals).
    pub fn state(&self) -> PathBuf {
        self.statedir().join("state")
    }

    /// Trust material: `/var/lib/dispatcher/keys`, mode 0700.
    ///
    /// Signing seeds and verify keys are files here and are referenced by
    /// path. No secret is ever written into a TOML.
    pub fn keys(&self) -> PathBuf {
        self.statedir().join("keys")
    }

    /// A file under the keys dir (e.g. `stage.seed`, `auth.pub.hex`).
    pub fn key_file(&self, file: &str) -> PathBuf {
        self.keys().join(file)
    }

    /// A component's own subtree: `/var/lib/dispatcher/<name>` (e.g.
    /// `designer`, `license`, `cve`, `malware`).
    pub fn component(&self, name: &str) -> PathBuf {
        self.statedir().join(name)
    }

    /// Canonical repo root: `/var/lib/dispatcher/repos` (the layout *within*
    /// it is `repo-layout`'s concern, not this crate's).
    ///
    /// A repo sits at `<root>/<name>` when it belongs to no stream and at
    /// `<root>/<stream>/<name>` when it does, so nothing may assume a fixed
    /// depth below this point. The authoritative path for a given repo is the
    /// topology's `root`; derive from this only when discovering repos.
    pub fn repos(&self) -> PathBuf {
        self.statedir().join("repos")
    }

    /// Recipe registries root: `/var/lib/dispatcher/recipes`.
    pub fn recipes(&self) -> PathBuf {
        self.statedir().join("recipes")
    }

    /// Composition descriptors: `/var/lib/dispatcher/compositions`.
    ///
    /// One `<name>/composition.toml` per immediate child. Hand-curated and
    /// archived outside this tree; the daemon scans it and never writes it,
    /// the same relationship [`recipes`] has to a registry checkout.
    ///
    /// [`recipes`]: Self::recipes
    pub fn compositions(&self) -> PathBuf {
        self.statedir().join("compositions")
    }

    /// Published image store: `/var/lib/dispatcher/images`.
    ///
    /// Beside [`repos`], not inside it: an image is a terminal artifact
    /// signed one at a time, not a package under a TUF snapshot. The layout
    /// within is `docs/design/image-store.md`'s concern, not this crate's.
    ///
    /// [`repos`]: Self::repos
    pub fn images(&self) -> PathBuf {
        self.statedir().join("images")
    }

    /// Catalog dir: `/var/lib/dispatcher/catalog`.
    pub fn catalog(&self) -> PathBuf {
        self.statedir().join("catalog")
    }

    /// Seed sysroot tarballs: `/var/lib/dispatcher/bootstrap`.
    pub fn bootstrap(&self) -> PathBuf {
        self.statedir().join("bootstrap")
    }

    /// Regenerable state root: `/var/cache/dispatcher`. Wiping this costs
    /// rebuild time and nothing else.
    pub fn cache(&self) -> PathBuf {
        self.at(CACHEDIR)
    }

    /// Content-addressed source fetch cache: `/var/cache/dispatcher/sources`.
    pub fn sources(&self) -> PathBuf {
        self.cache().join("sources")
    }

    /// A job's build tree: `/var/cache/dispatcher/work/<job-id>`.
    pub fn work(&self, job: &str) -> PathBuf {
        self.cache().join("work").join(job)
    }

    /// Per-job scratch publishes: `/var/cache/dispatcher/scratch-repos`.
    /// Kept out of [`repos`] so the published tree mirrors verbatim.
    ///
    /// [`repos`]: Self::repos
    pub fn scratch_repos(&self) -> PathBuf {
        self.cache().join("scratch-repos")
    }

    /// Federated base blob cache: `/var/cache/dispatcher/upstream`.
    pub fn upstream_cache(&self) -> PathBuf {
        self.cache().join("upstream")
    }

    /// Per-job build logs: `/var/log/dispatcher/jobs`.
    pub fn logs(&self) -> PathBuf {
        self.at(LOGDIR).join("jobs")
    }

    /// A daemon's Unix socket: `/run/dispatcher/<name>.sock` (e.g. `api`,
    /// `designer-api`). One home for every socket so clients and servers
    /// never disagree.
    pub fn socket(&self, name: &str) -> PathBuf {
        self.at(RUNTIMEDIR).join(format!("{name}.sock"))
    }

    /// A daemon socket a client group may reach: `/run/<name>/<name>.sock`.
    ///
    /// Not in [`RUNTIMEDIR`] on purpose. Sockets there are bound by their
    /// own service and carry the process umask, not a group, so the 0750
    /// on `/run/dispatcher` is the only thing keeping them off every local
    /// account -- making that directory traversable would expose all of
    /// them at once. A socket that deliberately grants a client group is
    /// bound by systemd with `SocketGroup=` and gets its own directory, so
    /// the grant is expressed on the socket instead of on a directory
    /// shared with every other daemon.
    pub fn client_socket(&self, name: &str) -> PathBuf {
        self.at(RUNDIR).join(name).join(format!("{name}.sock"))
    }
}

impl fmt::Display for Layout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.prefix {
            None => write!(f, "system layout"),
            Some(p) => write!(f, "layout under {}", p.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_layout_is_the_fhs_constants() {
        let l = Layout::system();
        assert_eq!(l.config_file("dispatch.toml"), PathBuf::from("/etc/dispatcher/dispatch.toml"));
        assert_eq!(l.topology(), PathBuf::from("/var/lib/dispatcher/topology.toml"));
        assert_eq!(l.key_file("stage.seed"), PathBuf::from("/var/lib/dispatcher/keys/stage.seed"));
        assert_eq!(l.component("designer"), PathBuf::from("/var/lib/dispatcher/designer"));
        assert_eq!(l.repos(), PathBuf::from("/var/lib/dispatcher/repos"));
        assert_eq!(l.compositions(), PathBuf::from("/var/lib/dispatcher/compositions"));
        assert_eq!(l.images(), PathBuf::from("/var/lib/dispatcher/images"));
        assert_eq!(l.state(), PathBuf::from("/var/lib/dispatcher/state"));
        assert_eq!(l.socket("api"), PathBuf::from("/run/dispatcher/api.sock"));
        assert_eq!(l.logs(), PathBuf::from("/var/log/dispatcher/jobs"));
        assert_eq!(l.work("job-7"), PathBuf::from("/var/cache/dispatcher/work/job-7"));
        assert_eq!(l.sources(), PathBuf::from("/var/cache/dispatcher/sources"));
    }

    #[test]
    fn under_reroots_every_tree_not_just_one() {
        let l = Layout::under("/stage");
        assert_eq!(l.config_file("dispatch.toml"), PathBuf::from("/stage/etc/dispatcher/dispatch.toml"));
        assert_eq!(l.topology(), PathBuf::from("/stage/var/lib/dispatcher/topology.toml"));
        assert_eq!(l.socket("api"), PathBuf::from("/stage/run/dispatcher/api.sock"));
        assert_eq!(l.logs(), PathBuf::from("/stage/var/log/dispatcher/jobs"));
        assert_eq!(l.cache(), PathBuf::from("/stage/var/cache/dispatcher"));
        assert_eq!(l.pkgdata("probes.toml"), PathBuf::from("/stage/usr/share/dispatcher/probes.toml"));
    }

    #[test]
    fn durable_and_regenerable_trees_never_overlap() {
        let l = Layout::system();
        assert!(!l.cache().starts_with(l.statedir()));
        assert!(!l.statedir().starts_with(l.cache()));
        for durable in [
            l.repos(),
            l.catalog(),
            l.recipes(),
            l.compositions(),
            l.images(),
            l.keys(),
            l.state(),
            l.bootstrap(),
        ] {
            assert!(durable.starts_with(l.statedir()), "{durable:?} must be durable");
            assert!(!durable.starts_with(l.cache()), "{durable:?} must not be cache");
        }
        for regen in [l.sources(), l.work("j"), l.upstream_cache(), l.scratch_repos()] {
            assert!(regen.starts_with(l.cache()), "{regen:?} must be cache");
        }
    }

    #[test]
    fn sockets_live_in_run_not_under_state() {
        let l = Layout::system();
        let sock = l.socket("api");
        assert!(sock.starts_with("/run/dispatcher"));
        assert!(!sock.starts_with(l.statedir()));
    }

    #[test]
    /// A client-reachable socket sits in its own directory, not in the
    /// shared one. `/run/dispatcher` is 0750 and that mode is the only
    /// thing protecting the umask-bound sockets inside it, so a socket
    /// opened to a client group cannot live there.
    fn client_sockets_get_their_own_directory() {
        let l = Layout::system();
        let sock = l.client_socket("designer-api");
        assert_eq!(sock, PathBuf::from("/run/designer-api/designer-api.sock"));
        assert!(!sock.starts_with("/run/dispatcher"));
        assert!(!sock.starts_with(l.statedir()));
        assert_ne!(sock, l.socket("designer-api"));
    }

    #[test]
    fn factory_is_the_only_source_of_a_fresh_etc() {
        let l = Layout::system();
        assert_eq!(
            l.factory_file("dispatch.toml"),
            PathBuf::from("/usr/share/factory/etc/dispatcher/dispatch.toml"),
        );
        assert_ne!(l.factory_file("dispatch.toml"), l.config_file("dispatch.toml"));
    }

    #[test]
    fn from_root_arg_none_is_the_system() {
        assert_eq!(Layout::from_root_arg(None), Layout::system());
        assert_eq!(Layout::from_root_arg(Some("/t".into())), Layout::under("/t"));
    }

    #[test]
    fn pkg_trust_root_lowercases_the_repo_name() {
        assert_eq!(Layout::system().pkg_trust_root("Base"), PathBuf::from("/etc/pkg/base.root.json"));
        assert_eq!(
            Layout::under("/stage").pkg_trust_root("MixedCase"),
            PathBuf::from("/stage/etc/pkg/mixedcase.root.json"),
        );
    }

    #[test]
    fn remaining_accessors_and_display() {
        let sys = Layout::system();
        let st = Layout::under("/stage");
        assert_eq!(sys.sysconf(), PathBuf::from("/etc/dispatcher"));
        assert_eq!(st.sysconf(), PathBuf::from("/stage/etc/dispatcher"));
        assert_eq!(sys.bootstrap(), PathBuf::from("/var/lib/dispatcher/bootstrap"));
        assert_eq!(sys.scratch_repos(), PathBuf::from("/var/cache/dispatcher/scratch-repos"));
        assert_eq!(sys.prefix(), None);
        assert_eq!(st.prefix(), Some(Path::new("/stage")));
        assert_eq!(sys.to_string(), "system layout");
        assert_eq!(st.to_string(), "layout under /stage");
    }

    #[test]
    fn default_is_the_system_layout() {
        assert_eq!(Layout::default(), Layout::system());
    }

    #[test]
    fn every_accessor_stays_under_the_prefix() {
        let l = Layout::under("/stage");
        for p in [
            l.sysconf(),
            l.config_file("dispatch.toml"),
            l.pkg_trust_root("Base"),
            l.factory_file("dispatch.toml"),
            l.pkgdata("probes.toml"),
            l.statedir(),
            l.topology(),
            l.state(),
            l.keys(),
            l.key_file("stage.seed"),
            l.component("designer"),
            l.repos(),
            l.recipes(),
            l.compositions(),
            l.images(),
            l.catalog(),
            l.bootstrap(),
            l.cache(),
            l.sources(),
            l.work("job-7"),
            l.scratch_repos(),
            l.upstream_cache(),
            l.logs(),
            l.socket("api"),
            l.client_socket("designer-api"),
        ] {
            assert!(p.starts_with("/stage") && p != Path::new("/stage"), "{p:?} escapes the prefix");
        }
        assert_eq!(l.client_socket("designer-api"), PathBuf::from("/stage/run/designer-api/designer-api.sock"));
        assert_eq!(l.factory_file("a"), PathBuf::from("/stage/usr/share/factory/etc/dispatcher/a"));
    }

    #[test]
    fn segment_arguments_are_joined_unvalidated() {
        let l = Layout::system();
        assert_eq!(l.component("/x"), PathBuf::from("/x"));
        assert_eq!(l.key_file("/etc/shadow"), PathBuf::from("/etc/shadow"));
        assert_eq!(l.work(".."), PathBuf::from("/var/cache/dispatcher/work/.."));
        assert_eq!(l.pkg_trust_root("../X"), PathBuf::from("/etc/pkg/../x.root.json"));
    }

    #[test]
    fn empty_and_trailing_slash_prefixes() {
        assert_eq!(Layout::under("").statedir(), PathBuf::from("var/lib/dispatcher"));
        assert_eq!(Layout::under("/stage/").statedir(), PathBuf::from("/stage/var/lib/dispatcher"));
        assert_eq!(Layout::under("/stage/").socket("api"), Layout::under("/stage").socket("api"));
    }

    #[test]
    fn a_relative_prefix_still_joins_cleanly() {
        let l = Layout::under("stage");
        assert_eq!(l.statedir(), PathBuf::from("stage/var/lib/dispatcher"));
    }
}
