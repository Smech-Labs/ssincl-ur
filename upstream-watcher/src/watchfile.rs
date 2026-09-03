//! Watch-config file: which upstreams to watch, with which backend,
//! into which designer closure.
//!
//! One TOML file drives the whole service. Top-level keys set the
//! shared defaults (state root, recipe root, closure, designer-mcp
//! command, poll interval); each `[[upstream]]` entry names one
//! watched recipe and its feed. The Anitya name-mapping table lives
//! here as data: an entry's `name` is the recipe (and state key),
//! its `anitya` key is the release-monitoring.org package, and the
//! two differ exactly where the mapping is non-trivial (`gnupg` ->
//! `gnupg2`, `mpc` -> `libmpc`, `python` -> `python3.14`, the
//! `python-*` prefixes).
//!
//! ```toml
//! state_root = "/var/lib/upstream-watcher"   # optional; XDG default
//! recipe_root = "/data/recipes/dev/recipes"
//! closure = "upstream-bumps"
//! designer_mcp = "designer-mcp serve /data/designer"
//! poll_interval = 21600                      # seconds; default 6h
//!
//! [[upstream]]
//! name = "util-linux"
//! anitya = "util-linux"
//!
//! [[upstream]]
//! name = "gnupg"
//! anitya = "gnupg2"        # Fedora "gnupg" is the legacy 1.4 branch
//!
//! [[upstream]]
//! name = "rhash"
//! github = "rhash/RHash"
//! closure = "rhash-bumps"  # per-upstream overrides
//! poll_interval = 3600
//! ```
//!
//! All configured paths must be absolute: the service may run as a
//! daemon with an arbitrary cwd, and candidate dirs travel to the
//! designer-mcp server as absolute paths.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::config::{SourceKind, WatchConfig};
use crate::error::Error;
use crate::state::default_state_root;
use crate::track::Track;

/// Default poll cadence when the file sets none: 6 hours.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 6 * 60 * 60;

/// A parsed, fully resolved watch-config file.
#[derive(Debug, Clone)]
pub struct WatchSet {
    /// designer-mcp server command, whitespace-split.
    pub designer_mcp: Vec<String>,
    /// Watcher-owned state root (shared by all entries).
    pub state_root: PathBuf,
    /// Registry root, when configured -- enables the coverage check
    /// (registry recipes with no watch entry = seeding drift). `None`
    /// when every entry set an explicit `tree`.
    pub recipe_root: Option<PathBuf>,
    /// Recipes deliberately not watched -- excluded from drift.
    pub excluded: Vec<String>,
    pub entries: Vec<WatchEntry>,
}

/// One watched upstream, resolved against the file's defaults:
/// everything a single submit iteration needs.
#[derive(Debug, Clone)]
pub struct WatchEntry {
    /// Recipe name. Keys the state file, names the designer target,
    /// and must equal the recipe dir's terminal directory name.
    pub name: String,
    /// Designer closure the bump candidate is filed into.
    pub closure: String,
    /// Provenance recorded on the designer's target row.
    pub upstream_note: String,
    /// Optional version-track predicate (a Lua snippet): observed
    /// versions the predicate rejects are skipped instead of bumped
    /// (e.g. `return v.minor % 2 == 0` keeps a recipe on a stable
    /// even-minor series).
    pub track: Option<Track>,
    /// Optional per-recipe version pack Lua snippet: repacks a dotted
    /// version into the form the download url spells it (sqlite `3.53.2`
    /// -> `3530200`) so the bump url deriver can rewrite it. A validated
    /// snippet string; `None` for the dotted-url majority.
    pub pack: Option<String>,
    /// The reverse of [`WatchEntry::pack`]: a Lua snippet turning the
    /// packed form an upstream REPORTS into the dotted form the recipe
    /// carries (7-zip publishes 26.02 as `7z2602`, so the listing yields
    /// `2602`). Applied to the observed version before anything else
    /// sees it -- last-seen, the track predicate and the bump planner
    /// all work in dotted terms. `None` for the dotted majority.
    pub unpack: Option<String>,
    pub config: WatchConfig,
    /// Designer `origin` for filed candidates. "upstream-watcher" for the
    /// watch loop; the on-demand `bump` subcommand overrides it (e.g.
    /// "cve-watcher") to attribute CVE-driven bumps.
    pub origin: String,
    /// The fact behind a non-routine origin, carried to the designer's
    /// promotion rationale (CVE ids for a cve-watcher bump). Always
    /// `None` on the watch loop: a routine version bump is fully
    /// described by its version vector.
    pub cause: Option<String>,
    /// A Rust root application: a new release regenerates the whole crate
    /// closure via rust_plan instead of filing a version-bump candidate.
    pub rust_root: bool,
    /// Which workspace member of the release tarball to plan. The lock is
    /// one per workspace, so naming a member is how you pick what gets
    /// planned; a virtual workspace root cannot be planned at all. `None`
    /// derives it from the recipe name.
    pub rust_member: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    state_root: Option<PathBuf>,
    recipe_root: Option<PathBuf>,
    closure: Option<String>,
    designer_mcp: String,
    poll_interval: Option<u64>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    upstream: Vec<RawUpstream>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstream {
    name: String,
    github: Option<String>,
    anitya: Option<String>,
    index: Option<String>,
    crates: Option<String>,
    cpan: Option<String>,
    distro: Option<String>,
    pattern: Option<String>,
    tree: Option<PathBuf>,
    closure: Option<String>,
    poll_interval: Option<u64>,
    api_base: Option<String>,
    track: Option<String>,
}

/// Read and parse the watch-config file at `path`.
pub fn load(path: &Path) -> Result<WatchSet, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse(&text, path)
}

/// Parse watch-config `text` (`path` is for error reporting only).
pub fn parse(text: &str, path: &Path) -> Result<WatchSet, Error> {
    let raw: RawFile = toml::from_str(text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    let bad = |message: String| Error::WatchFile {
        path: path.to_path_buf(),
        message,
    };

    let designer_mcp: Vec<String> = raw
        .designer_mcp
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if designer_mcp.is_empty() {
        return Err(bad("designer_mcp command is empty".into()));
    }
    if raw.upstream.is_empty() {
        return Err(bad("no [[upstream]] entries".into()));
    }
    let state_root = raw.state_root.unwrap_or_else(default_state_root);
    for (key, p) in [
        ("state_root", Some(&state_root)),
        ("recipe_root", raw.recipe_root.as_ref()),
    ] {
        if let Some(p) = p {
            if !p.is_absolute() {
                return Err(bad(format!("{key} {} must be absolute", p.display())));
            }
        }
    }
    let default_interval = interval(raw.poll_interval, "poll_interval", &bad)?
        .unwrap_or(Duration::from_secs(DEFAULT_POLL_INTERVAL_SECS));

    let mut seen = BTreeSet::new();
    let mut entries = Vec::with_capacity(raw.upstream.len());
    for u in raw.upstream {
        if u.name.is_empty() {
            return Err(bad("[[upstream]] with empty name".into()));
        }
        if !seen.insert(u.name.clone()) {
            return Err(bad(format!(
                "duplicate upstream name {:?} (names key state files and designer targets)",
                u.name
            )));
        }
        let tree = match u.tree {
            Some(t) => {
                if !t.is_absolute() {
                    return Err(bad(format!(
                        "upstream {:?}: tree {} must be absolute",
                        u.name,
                        t.display()
                    )));
                }
                t
            }
            None => match &raw.recipe_root {
                Some(root) => root.join(&u.name),
                None => {
                    return Err(bad(format!(
                        "upstream {:?} has no tree and no top-level recipe_root",
                        u.name
                    )));
                }
            },
        };
        if tree.file_name().and_then(|n| n.to_str()) != Some(u.name.as_str()) {
            return Err(bad(format!(
                "upstream {:?}: tree {} must end in the upstream name (it keys state and the designer target)",
                u.name,
                tree.display()
            )));
        }
        // `distro` is anitya-only; `pattern` is index-only.
        let source_kind = match (u.github, u.anitya, u.index, u.crates, u.cpan) {
            (Some(repo), None, None, None, None) => {
                if repo.split('/').filter(|p| !p.is_empty()).count() != 2 {
                    return Err(bad(format!(
                        "upstream {:?}: github wants OWNER/REPO, got {repo:?}",
                        u.name
                    )));
                }
                reject_field(&u.name, "distro", u.distro.is_some(), "anitya", &bad)?;
                reject_field(&u.name, "pattern", u.pattern.is_some(), "index", &bad)?;
                SourceKind::GithubReleases { repo }
            }
            (None, Some(package), None, None, None) => {
                reject_field(&u.name, "pattern", u.pattern.is_some(), "index", &bad)?;
                SourceKind::ReleaseMonitoringOrg {
                    distro: u.distro.unwrap_or_else(|| "Fedora".into()),
                    package,
                }
            }
            (None, None, Some(index_url), None, None) => {
                reject_field(&u.name, "distro", u.distro.is_some(), "anitya", &bad)?;
                let pattern = match u.pattern.clone() {
                    Some(p) => p,
                    None => derive_index_pattern(&u.name, &tree, &bad)?,
                };
                crate::index::compile(&pattern, &index_url)
                    .map_err(|e| bad(format!("upstream {:?}: {e}", u.name)))?;
                SourceKind::FtpIndex {
                    url: index_url,
                    version_regex: pattern,
                }
            }
            (None, None, None, Some(crate_name), None) => {
                reject_field(&u.name, "distro", u.distro.is_some(), "anitya", &bad)?;
                reject_field(&u.name, "pattern", u.pattern.is_some(), "index", &bad)?;
                SourceKind::CratesIo { crate_name }
            }
            (None, None, None, None, Some(distribution)) => {
                reject_field(&u.name, "distro", u.distro.is_some(), "anitya", &bad)?;
                reject_field(&u.name, "pattern", u.pattern.is_some(), "index", &bad)?;
                SourceKind::MetaCpan { distribution }
            }
            _ => {
                return Err(bad(format!(
                    "upstream {:?}: exactly one of github / anitya / index / crates / cpan is required",
                    u.name
                )));
            }
        };
        let closure = match u.closure.or_else(|| raw.closure.clone()) {
            Some(c) => c,
            None => {
                return Err(bad(format!(
                    "upstream {:?} has no closure and no top-level closure",
                    u.name
                )));
            }
        };
        let poll_interval = interval(u.poll_interval, &format!("upstream {:?} poll_interval", u.name), &bad)?
            .unwrap_or(default_interval);
        let track = match u.track {
            Some(t) => Some(
                Track::parse(&t)
                    .map_err(|e| bad(format!("upstream {:?}: {e}", u.name)))?,
            ),
            None => None,
        };
        let upstream_url = u
            .api_base
            .unwrap_or_else(|| source_kind.default_api_base().to_string());
        entries.push(WatchEntry {
            name: u.name,
            closure,
            upstream_note: source_kind.provenance(),
            track,
            // The watch-config file format does not carry pack/unpack;
            // the live path is the DB (reconcile from the registry).
            pack: None,
            unpack: None,
            config: WatchConfig {
                source_kind,
                upstream_url,
                recipe_dir: tree,
                state_root: state_root.clone(),
                poll_interval,
            },
            origin: "upstream-watcher".to_string(),
            cause: None,
            // The legacy watch-config path does not model rust roots; the
            // live DB path (reconcile) populates this.
            rust_root: false,
            rust_member: None,
        });
    }
    Ok(WatchSet {
        designer_mcp,
        state_root,
        recipe_root: raw.recipe_root,
        excluded: raw.exclude,
        entries,
    })
}

/// Registry coverage: which recipes under `recipe_root` are watched,
/// which are unwatched but watchable (seeding drift), and which have
/// no upstream to watch (source-less synthetic packages).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub watched: Vec<String>,
    pub drift: Vec<String>,
    pub unwatchable: Vec<String>,
    /// Deliberately excluded (config `exclude` list) -- not drift.
    pub excluded: Vec<String>,
}

/// Diff the watch set against the registry. `None` when the config
/// set no `recipe_root` (every entry used an explicit tree, so there
/// is no registry to diff against).
pub fn coverage(set: &WatchSet) -> Result<Option<Coverage>, Error> {
    let Some(root) = set.recipe_root.as_ref() else {
        return Ok(None);
    };
    let watched: BTreeSet<&str> = set.entries.iter().map(|e| e.name.as_str()).collect();
    let excluded: BTreeSet<&str> = set.excluded.iter().map(|s| s.as_str()).collect();
    let mut cov = Coverage::default();
    let entries = std::fs::read_dir(root).map_err(|source| Error::Read {
        path: root.clone(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Read {
            path: root.clone(),
            source,
        })?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if watched.contains(name.as_str()) {
            cov.watched.push(name);
            continue;
        }
        if excluded.contains(name.as_str()) {
            cov.excluded.push(name);
            continue;
        }
        let recipe = crate::bump::recipe_path(&entry.path());
        let watchable = std::fs::read_to_string(&recipe)
            .ok()
            .and_then(|text| crate::bump::primary_filename_and_version(&text, &recipe).ok())
            .is_some();
        if watchable {
            cov.drift.push(name);
        } else {
            cov.unwatchable.push(name);
        }
    }
    cov.watched.sort();
    cov.drift.sort();
    cov.unwatchable.sort();
    cov.excluded.sort();
    Ok(Some(cov))
}

/// Auto-derive an index version_regex from the recipe's current
/// primary-source filename, so an index entry usually needs no
/// explicit `pattern`. Reads `<tree>/recipe.toml`.
fn derive_index_pattern(
    name: &str,
    tree: &Path,
    bad: &impl Fn(String) -> Error,
) -> Result<String, Error> {
    let recipe = crate::bump::recipe_path(tree);
    let text = std::fs::read_to_string(&recipe).map_err(|e| {
        bad(format!(
            "upstream {name:?}: index has no pattern and {} is unreadable: {e}",
            recipe.display()
        ))
    })?;
    let (filename, version) =
        crate::bump::primary_filename_and_version(&text, &recipe).map_err(|e| {
            bad(format!("upstream {name:?}: cannot derive a pattern: {e}"))
        })?;
    crate::index::derive_pattern(&filename, &version).ok_or_else(|| {
        bad(format!(
            "upstream {name:?}: version {version:?} not found in source filename {filename:?}; set an explicit pattern"
        ))
    })
}

/// Reject a field that only applies to a different backend.
fn reject_field(
    name: &str,
    field: &str,
    present: bool,
    belongs_to: &str,
    bad: &impl Fn(String) -> Error,
) -> Result<(), Error> {
    if present {
        return Err(bad(format!(
            "upstream {name:?}: {field} only applies to {belongs_to}"
        )));
    }
    Ok(())
}

fn interval(
    secs: Option<u64>,
    what: &str,
    bad: &impl Fn(String) -> Error,
) -> Result<Option<Duration>, Error> {
    match secs {
        Some(0) => Err(bad(format!("{what} must be > 0 seconds"))),
        Some(s) => Ok(Some(Duration::from_secs(s))),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_poll_interval_is_six_hours() {
        // 6 * 60 * 60; any `* -> +`/`/` distorts the cadence.
        assert_eq!(DEFAULT_POLL_INTERVAL_SECS, 21_600);
    }

    fn parse_str(text: &str) -> Result<WatchSet, Error> {
        parse(text, Path::new("/etc/uw/watch.toml"))
    }

    fn message(err: Error) -> String {
        match err {
            Error::WatchFile { message, .. } => message,
            other => panic!("expected WatchFile, got {other:?}"),
        }
    }

    const FULL: &str = r#"
state_root = "/var/lib/uw"
recipe_root = "/data/recipes/dev/recipes"
closure = "upstream-bumps"
designer_mcp = "designer-mcp serve /data/designer"
poll_interval = 7200

[[upstream]]
name = "util-linux"
anitya = "util-linux"

[[upstream]]
name = "gnupg"
anitya = "gnupg2"
distro = "Fedora"

[[upstream]]
name = "rhash"
github = "rhash/RHash"
tree = "/elsewhere/rhash"
closure = "rhash-bumps"
poll_interval = 3600
api_base = "https://github.example"
"#;

    #[test]
    fn parses_full_file_with_defaults_and_overrides() {
        let set = parse_str(FULL).unwrap();
        assert_eq!(
            set.designer_mcp,
            vec!["designer-mcp", "serve", "/data/designer"]
        );
        assert_eq!(set.entries.len(), 3);

        let ul = &set.entries[0];
        assert_eq!(ul.name, "util-linux");
        assert_eq!(ul.closure, "upstream-bumps");
        assert_eq!(
            ul.config.recipe_dir,
            Path::new("/data/recipes/dev/recipes/util-linux")
        );
        assert_eq!(ul.config.state_root, Path::new("/var/lib/uw"));
        assert_eq!(ul.config.poll_interval, Duration::from_secs(7200));
        assert_eq!(ul.config.upstream_url, "https://release-monitoring.org");
        assert_eq!(
            ul.upstream_note,
            "https://release-monitoring.org/ (Fedora package util-linux)"
        );

        let rh = &set.entries[2];
        assert_eq!(rh.closure, "rhash-bumps");
        assert_eq!(rh.config.recipe_dir, Path::new("/elsewhere/rhash"));
        assert_eq!(rh.config.poll_interval, Duration::from_secs(3600));
        assert_eq!(rh.config.upstream_url, "https://github.example");
        assert_eq!(rh.upstream_note, "https://github.com/rhash/RHash (releases)");
    }

    #[test]
    fn anitya_name_mapping_keeps_recipe_name_as_state_key() {
        // The mapping table case: recipe "gnupg", Anitya "gnupg2".
        let set = parse_str(FULL).unwrap();
        let g = &set.entries[1];
        assert_eq!(g.name, "gnupg");
        assert_eq!(
            g.config.recipe_dir,
            Path::new("/data/recipes/dev/recipes/gnupg")
        );
        match &g.config.source_kind {
            SourceKind::ReleaseMonitoringOrg { distro, package } => {
                assert_eq!(distro, "Fedora");
                assert_eq!(package, "gnupg2");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_a_track_template_per_upstream() {
        let set = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "gnupg"
anitya = "gnupg2"
track = "return v.minor % 2 == 0"

[[upstream]]
name = "zlib"
github = "madler/zlib"
"#,
        )
        .unwrap();
        let g = &set.entries[0];
        let track = g.track.as_ref().expect("gnupg has a track");
        assert_eq!(track.to_string(), "return v.minor % 2 == 0");
        assert!(track.matches("2.4.9").unwrap());
        assert!(!track.matches("2.5.20").unwrap());
        assert!(set.entries[1].track.is_none());
    }

    #[test]
    fn parses_an_index_entry() {
        let set = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "isl"
index = "https://libisl.sourceforge.io/"
pattern = "isl-([0-9][0-9.]*[0-9])\\.tar\\.xz"
"#,
        )
        .unwrap();
        let e = &set.entries[0];
        match &e.config.source_kind {
            SourceKind::FtpIndex { url, version_regex } => {
                assert_eq!(url, "https://libisl.sourceforge.io/");
                assert!(version_regex.contains("isl-"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(e.config.upstream_url, "https://libisl.sourceforge.io/");
        assert_eq!(e.upstream_note, "https://libisl.sourceforge.io/ (directory index)");
    }

    #[test]
    fn parses_a_cpan_entry() {
        let set = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "perl-Class-Inspector"
cpan = "Class-Inspector"
"#,
        )
        .unwrap();
        let e = &set.entries[0];
        match &e.config.source_kind {
            SourceKind::MetaCpan { distribution } => assert_eq!(distribution, "Class-Inspector"),
            other => panic!("{other:?}"),
        }
        // The entry name keys state and the designer target (so it is the
        // recipe dir name); the distribution is CPAN's own name for it.
        assert_eq!(e.name, "perl-Class-Inspector");
        assert_eq!(e.config.upstream_url, "https://fastapi.metacpan.org");
        assert_eq!(
            e.upstream_note,
            "https://metacpan.org/dist/Class-Inspector (metacpan)"
        );
    }

    #[test]
    fn rejects_cpan_alongside_another_selector() {
        let err = parse_str(
            "state_root = \"/s\"\nrecipe_root = \"/r\"\nclosure = \"c\"\ndesigner_mcp = \"d\"\n\n[[upstream]]\nname = \"z\"\ncpan = \"Foo\"\nanitya = \"foo\"\n",
        )
        .unwrap_err();
        assert!(format!("{err}").contains("exactly one of"), "{err}");
    }

    #[test]
    fn index_entry_auto_derives_the_pattern_from_the_recipe() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("isl");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            tree.join("recipe.toml"),
            "[recipe]\nname = \"isl\"\nversion = \"0.27\"\nrelease = 1\n\n[[source]]\nurl = \"https://libisl.sourceforge.io/isl-0.27.tar.xz\"\nsha256 = \"00\"\n",
        )
        .unwrap();
        let toml = format!(
            "state_root = \"/s\"\nclosure = \"c\"\ndesigner_mcp = \"d\"\n\n[[upstream]]\nname = \"isl\"\nindex = \"https://libisl.sourceforge.io/\"\ntree = \"{}\"\n",
            tree.display()
        );
        let set = parse_str(&toml).unwrap();
        match &set.entries[0].config.source_kind {
            SourceKind::FtpIndex { version_regex, .. } => {
                assert_eq!(version_regex, r"isl\-([0-9]+(?:[._][0-9]+)*)\.tar\.xz");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn index_entry_without_pattern_or_readable_recipe_fails_loud() {
        // recipe_root points nowhere -> derivation can't read it.
        let err = parse_str(&one_upstream(
            "name = \"isl\"\nindex = \"https://x/\"",
        ))
        .unwrap_err();
        // one_upstream sets recipe_root=/r (nonexistent), so the
        // derive path is taken and fails on the unreadable recipe.
        assert!(message(err).contains("unreadable"));
    }

    #[test]
    fn index_entry_rejects_a_bad_regex() {
        let err = parse_str(&one_upstream(
            "name = \"isl\"\nindex = \"https://x/\"\npattern = \"isl-([0-9\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("invalid version_regex"));
    }

    #[test]
    fn index_entry_rejects_a_capture_less_pattern() {
        let err = parse_str(&one_upstream(
            "name = \"isl\"\nindex = \"https://x/\"\npattern = \"isl-[0-9.]+\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("capture group"));
    }

    #[test]
    fn pattern_is_rejected_on_non_index_backends() {
        let err = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\npattern = \"x(.+)\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("pattern only applies to index"));
    }

    #[test]
    fn rejects_more_than_one_source_selector() {
        let err = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\nindex = \"https://x/\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("exactly one of github / anitya / index"));
    }

    #[test]
    fn rejects_a_malformed_track_template() {
        let err =
            parse_str(&one_upstream("name = \"z\"\ngithub = \"a/z\"\ntrack = \"2.{prime}\"")).unwrap_err();
        let m = message(err);
        assert!(m.contains("{prime}"), "{m}");
    }

    #[test]
    fn poll_interval_defaults_to_six_hours() {
        let set = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "zlib"
github = "madler/zlib"
"#,
        )
        .unwrap();
        assert_eq!(
            set.entries[0].config.poll_interval,
            Duration::from_secs(DEFAULT_POLL_INTERVAL_SECS)
        );
    }

    #[test]
    fn toml_syntax_error_surfaces_as_parse() {
        let err = parse_str("designer_mcp = =").unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = parse_str(
            r#"
state_root = "/s"
closure = "c"
designer_mcp = "d"
surprise = true

[[upstream]]
name = "zlib"
github = "madler/zlib"
tree = "/r/zlib"
"#,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn rejects_empty_upstream_list() {
        let err = parse_str(r#"state_root = "/s"
designer_mcp = "d""#)
            .unwrap_err();
        assert!(message(err).contains("no [[upstream]]"));
    }

    #[test]
    fn rejects_empty_designer_mcp() {
        let err = parse_str(
            r#"
state_root = "/s"
designer_mcp = "  "

[[upstream]]
name = "zlib"
github = "madler/zlib"
tree = "/r/zlib"
closure = "c"
"#,
        )
        .unwrap_err();
        assert!(message(err).contains("designer_mcp"));
    }

    fn one_upstream(body: &str) -> String {
        format!(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
{body}
"#
        )
    }

    #[test]
    fn rejects_both_or_neither_source() {
        for body in [
            "name = \"z\"\ngithub = \"a/b\"\nanitya = \"z\"",
            "name = \"z\"",
        ] {
            let err = parse_str(&one_upstream(body)).unwrap_err();
            assert!(message(err).contains("exactly one of github / anitya"));
        }
    }

    #[test]
    fn rejects_bad_github_shape() {
        let err = parse_str(&one_upstream("name = \"z\"\ngithub = \"justowner\"")).unwrap_err();
        assert!(message(err).contains("OWNER/REPO"));
    }

    #[test]
    fn rejects_distro_on_github_entries() {
        let err = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\ndistro = \"Fedora\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("distro only applies to anitya"));
    }

    #[test]
    fn rejects_duplicate_names() {
        let err = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "zlib"
github = "madler/zlib"

[[upstream]]
name = "zlib"
anitya = "zlib"
"#,
        )
        .unwrap_err();
        assert!(message(err).contains("duplicate upstream name"));
    }

    #[test]
    fn rejects_missing_closure() {
        let err = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
designer_mcp = "d"

[[upstream]]
name = "zlib"
github = "madler/zlib"
"#,
        )
        .unwrap_err();
        assert!(message(err).contains("no closure"));
    }

    #[test]
    fn rejects_missing_tree_without_recipe_root() {
        let err = parse_str(
            r#"
state_root = "/s"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "zlib"
github = "madler/zlib"
"#,
        )
        .unwrap_err();
        assert!(message(err).contains("no tree and no top-level recipe_root"));
    }

    #[test]
    fn rejects_relative_paths() {
        let err = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\ntree = \"rel/z\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("must be absolute"));

        let err = parse_str(
            r#"
state_root = "rel"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"

[[upstream]]
name = "zlib"
github = "madler/zlib"
"#,
        )
        .unwrap_err();
        assert!(message(err).contains("state_root rel must be absolute"));
    }

    #[test]
    fn rejects_tree_not_ending_in_name() {
        let err = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\ntree = \"/r/other\"",
        ))
        .unwrap_err();
        assert!(message(err).contains("must end in the upstream name"));
    }

    #[test]
    fn rejects_zero_poll_intervals() {
        let err = parse_str(
            r#"
state_root = "/s"
recipe_root = "/r"
closure = "c"
designer_mcp = "d"
poll_interval = 0

[[upstream]]
name = "zlib"
github = "madler/zlib"
"#,
        )
        .unwrap_err();
        assert!(message(err).contains("> 0 seconds"));

        let err = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\npoll_interval = 0",
        ))
        .unwrap_err();
        assert!(message(err).contains("> 0 seconds"));
    }

    #[test]
    fn rejects_empty_upstream_name() {
        let err = parse_str(&one_upstream("name = \"\"\ngithub = \"a/z\"")).unwrap_err();
        assert!(message(err).contains("empty name"));
    }

    #[test]
    fn load_surfaces_missing_file_as_read_error() {
        let err = load(Path::new("/nonexistent/watch.toml")).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "{err:?}");
    }

    #[test]
    fn load_reads_a_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("watch.toml");
        std::fs::write(&p, FULL).unwrap();
        assert_eq!(load(&p).unwrap().entries.len(), 3);
    }

    #[test]
    fn coverage_classifies_watched_drift_and_unwatchable() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("recipes");
        let plant = |name: &str, body: &str| {
            let d = root.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("recipe.toml"), body).unwrap();
        };
        // watched (has an entry), drift (no entry, has a source url),
        // unwatchable (no entry, no source url).
        plant("zlib", "[recipe]\nname=\"zlib\"\nversion=\"1\"\nrelease=1\n");
        plant(
            "drifter",
            "[recipe]\nname=\"drifter\"\nversion=\"1.0\"\nrelease=1\n\n[[source]]\nurl=\"https://x/drifter-1.0.tar.gz\"\nsha256=\"0\"\n",
        );
        plant("filesystem", "[recipe]\nname=\"filesystem\"\nversion=\"1\"\nrelease=1\n");

        let toml = format!(
            "state_root = \"/s\"\nrecipe_root = \"{}\"\nclosure = \"c\"\ndesigner_mcp = \"d\"\n\n[[upstream]]\nname = \"zlib\"\ngithub = \"madler/zlib\"\n",
            root.display()
        );
        let set = parse_str(&toml).unwrap();
        let cov = coverage(&set).unwrap().unwrap();
        assert_eq!(cov.watched, vec!["zlib"]);
        assert_eq!(cov.drift, vec!["drifter"]);
        assert_eq!(cov.unwatchable, vec!["filesystem"]);
    }

    #[test]
    fn coverage_is_none_without_recipe_root() {
        let set = parse_str(&one_upstream(
            "name = \"z\"\ngithub = \"a/z\"\ntree = \"/abs/z\"",
        ))
        .unwrap();
        // one_upstream sets recipe_root, so override: build a config
        // with explicit trees and no recipe_root.
        let no_root = "state_root = \"/s\"\nclosure = \"c\"\ndesigner_mcp = \"d\"\n\n[[upstream]]\nname = \"z\"\ngithub = \"a/z\"\ntree = \"/abs/z\"\n";
        let set2 = parse_str(no_root).unwrap();
        assert!(coverage(&set2).unwrap().is_none());
        let _ = set; // first parse exercises the recipe_root path
    }

    #[test]
    fn shipped_example_config_parses() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/watch.toml");
        let set = load(&p).unwrap();
        assert_eq!(set.entries.len(), 5);
        let gnupg = set.entries.iter().find(|e| e.name == "gnupg").unwrap();
        assert_eq!(
            gnupg.track.as_ref().unwrap().to_string(),
            "return v.minor % 2 == 0"
        );
        let isl = set.entries.iter().find(|e| e.name == "isl").unwrap();
        assert!(matches!(isl.config.source_kind, SourceKind::FtpIndex { .. }));
    }
}
