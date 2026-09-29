//! Client repo configuration: `/etc/pkg/repos.d/*.toml`, one file per repo,
//! plus the ordered chain those files describe.
//!
//! The chain is a precedence order, highest first. It is NOT a version
//! comparison: the first repo in the chain that pins a name answers for that
//! name, full stop. A repo that has deleted a package simply has no answer,
//! so a lower repo's stale copy never wins by accident.
//!
//! Order comes from the repos' own `consumes` edges when they declare them
//! (Common consumes Base, so Common sits above Base). `priority` is the
//! fallback for repos that declare no edge.
//!
//! ### What's not in here (yet): local pin overrides
//!
//! Every pin in the chain is producer-side. The operator can order repos and
//! disable them, but cannot say "for this one name, I decide". That gap is why
//! reverting a package does not currently stick.
//!
//! Reverting itself already works: `pkg install foo=<N-V-R>` routes through
//! the history index and resolves against `archive.json`, and the resolver
//! converges downward as readily as upward (`pkg_resolve::Goal::Converge` is
//! directionless by construction). But the move survives only until the next
//! `pkg upgrade`, which converges every installed package onto its repo pin
//! and puts the newer build straight back -- silently, because from the
//! chain's point of view nothing unusual happened. A revert that quietly
//! evaporates on the next update is worse than a refused one.
//!
//! The proposed mechanism is a local pin source, `/etc/pkg/pins.d/*.toml`,
//! sitting above every configured repo in the same precedence order this
//! module already builds. It is not a new concept, just the existing
//! first-repo-that-pins-wins rule with the operator at the top of the chain:
//! an entry names a package and the exact artifact it must be, and the chain
//! stops there. `pkg upgrade` then leaves it alone by ordinary precedence
//! rather than by a special case.
//!
//! Pinning by digest, not N-V-R -- two repos publish the same N-V-R with
//! different payloads, so an N-V-R does not name an artifact.
//!
//! Why this rather than reusing `pkg_resolve::Goal::Hold` (which exists,
//! is tested, and is currently unreachable -- no CLI surface, no
//! persistence): a hold says "do not touch this", an override says "this is
//! what it must be". The override is strictly more expressive, it survives
//! the package being absent from every repo, and it needs no new vocabulary.
//! A hold is then just an override at the currently-installed digest.
//!
//! Two things this must get right:
//!
//! - **Never silently fail to hold.** A revert either takes the override or
//!   says it will not stick. `--transient` is a legitimate opt-in for "does
//!   the older build fix my bug?", but it must be asked for, never the
//!   default surprise.
//! - **Stay loud afterwards.** An override is how a machine stops receiving
//!   security fixes for a package while every command keeps reporting
//!   success. Anything answering "is this system current?" has to report
//!   overridden-below-current as its own outcome class, ideally cross-checked
//!   against the CVE feed. This is the standard `versionlock` failure mode and
//!   it is a reporting problem, not a mechanism problem.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const DEFAULT_REPOS_DIR: &str = "/etc/pkg/repos.d";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    pub name: String,
    pub url: Option<String>,
    pub tuf_root: Option<PathBuf>,
    pub path: Option<PathBuf>,
    pub priority: i64,
    pub enabled: bool,
    /// Repos this one sits on top of. Operator-asserted here; the repo's own
    /// signed metadata is authoritative when it carries the edge.
    pub consumes: Vec<String>,
    /// The product line this repo belongs to, as it attested at add time.
    /// Recorded so `repo list` and the mixed-chain check work without a
    /// fetch; the repo's own signed pin file stays authoritative.
    ///
    /// `RawRepo` denies unknown fields, so a drop-in carrying this key is
    /// rejected outright by a `pkg` that predates it. Writing it therefore
    /// requires the client to be updated before the config is -- which is the
    /// order an image gives you for free, since both ship together.
    pub stream: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error("{path}: {source}")]
    Parse { path: PathBuf, source: toml::de::Error },
    #[error("{path}: {msg}")]
    Invalid { path: PathBuf, msg: String },
    #[error("repo {name} consumes {missing}, which is not configured")]
    DanglingConsume { name: String, missing: String },
    #[error("repo consume edges form a cycle involving {name}")]
    Cycle { name: String },
    #[error("duplicate repo name {name}")]
    Duplicate { name: String },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepo {
    name: String,
    url: Option<String>,
    tuf_root: Option<PathBuf>,
    path: Option<PathBuf>,
    #[serde(default)]
    priority: i64,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    consumes: Vec<String>,
    #[serde(default)]
    stream: Option<String>,
}

fn default_true() -> bool {
    true
}

/// A drop-in file and the repo it configures. What [`load_dir`] drops --
/// the path, and disabled repos -- is exactly what managing the config needs.
#[derive(Debug, Clone)]
pub struct DropIn {
    pub path: PathBuf,
    pub config: RepoConfig,
}

/// Every `*.toml` under `dir`, disabled ones included, each paired with the
/// file it came from. Duplicate names are not refused here: a disabled copy
/// alongside an enabled one is a legitimate way to park a repo, and only
/// [`load_dir`]'s enabled-only view has to be unambiguous.
pub fn scan_dir(dir: &Path) -> Result<Vec<DropIn>, Error> {
    let mut out = Vec::new();
    for path in toml_files(dir)? {
        let bytes = std::fs::read_to_string(&path)
            .map_err(|source| Error::Io { path: path.clone(), source })?;
        let raw: RawRepo = toml::from_str(&bytes)
            .map_err(|source| Error::Parse { path: path.clone(), source })?;
        let config = validate(raw, &path)?;
        out.push(DropIn { path, config });
    }
    Ok(out)
}

/// Render a drop-in file body. Goes through serde rather than string
/// formatting so a name or path carrying a quote cannot produce a file that
/// no longer parses back.
pub fn render(cfg: &RepoConfig) -> Result<String, Error> {
    let out = OutRepo {
        name: &cfg.name,
        url: cfg.url.as_deref(),
        tuf_root: cfg.tuf_root.as_deref(),
        path: cfg.path.as_deref(),
        priority: cfg.priority,
        enabled: cfg.enabled,
        consumes: &cfg.consumes,
        stream: cfg.stream.as_deref(),
    };
    toml::to_string(&out).map_err(|e| Error::Invalid {
        path: PathBuf::from(&cfg.name),
        msg: format!("cannot render repo config: {e}"),
    })
}

#[derive(serde::Serialize)]
struct OutRepo<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuf_root: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a Path>,
    priority: i64,
    enabled: bool,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    consumes: &'a [String],
    /// Omitted when absent, so a stream-less repo's drop-in is byte-identical
    /// to what an older `pkg` wrote -- and still parses under that older
    /// binary, which denies unknown fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<&'a str>,
}

fn toml_files(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(Error::Io { path: dir.to_path_buf(), source }),
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io { path: dir.to_path_buf(), source })?;
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "toml") {
            files.push(p);
        }
    }
    // Filename order so a numeric prefix reads as intended even before the
    // consume edges or priorities are applied.
    files.sort();
    Ok(files)
}

/// Read every `*.toml` under `dir`, skipping disabled repos. A missing
/// directory is not an error -- it means "no configured repos", which lets the
/// CLI flags stand alone.
pub fn load_dir(dir: &Path) -> Result<Vec<RepoConfig>, Error> {
    let files = toml_files(dir)?;
    let mut out = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for path in files {
        let bytes = std::fs::read_to_string(&path)
            .map_err(|source| Error::Io { path: path.clone(), source })?;
        let raw: RawRepo = toml::from_str(&bytes)
            .map_err(|source| Error::Parse { path: path.clone(), source })?;
        let cfg = validate(raw, &path)?;
        if !cfg.enabled {
            continue;
        }
        if !seen.insert(cfg.name.clone()) {
            return Err(Error::Duplicate { name: cfg.name });
        }
        out.push(cfg);
    }
    Ok(out)
}

fn validate(raw: RawRepo, path: &Path) -> Result<RepoConfig, Error> {
    let bad = |msg: &str| Error::Invalid { path: path.to_path_buf(), msg: msg.to_string() };
    if raw.name.trim().is_empty() {
        return Err(bad("name must not be empty"));
    }
    match (&raw.url, &raw.path) {
        (Some(_), Some(_)) => return Err(bad("set url or path, not both")),
        (None, None) => return Err(bad("set either url (remote) or path (local)")),
        (Some(_), None) if raw.tuf_root.is_none() => {
            return Err(bad("url needs tuf_root; remote manifests need a trust anchor"));
        }
        (None, Some(_)) if raw.tuf_root.is_some() => {
            return Err(bad("tuf_root applies only to url repos; a path repo is not verified"));
        }
        _ => {}
    }
    Ok(RepoConfig {
        name: raw.name,
        url: raw.url,
        tuf_root: raw.tuf_root,
        path: raw.path,
        priority: raw.priority,
        enabled: raw.enabled,
        consumes: raw.consumes,
        stream: raw.stream,
    })
}

/// Order the configured repos into the precedence chain, highest first.
///
/// Repos that declare `consumes` are ordered by those edges: a consumer sits
/// above everything it consumes. Repos with no edges fall back to `priority`
/// (descending), then name, for a deterministic order.
pub fn order(repos: Vec<RepoConfig>) -> Result<Vec<RepoConfig>, Error> {
    let by_name: BTreeMap<&str, &RepoConfig> =
        repos.iter().map(|r| (r.name.as_str(), r)).collect();
    for r in &repos {
        for c in &r.consumes {
            if !by_name.contains_key(c.as_str()) {
                return Err(Error::DanglingConsume {
                    name: r.name.clone(),
                    missing: c.clone(),
                });
            }
        }
    }

    // Kahn's algorithm: a repo is ready once every repo consuming it is
    // placed, and the ready repo with the highest priority goes next. A
    // pre-order walk would place a consumed repo on its first edge, above a
    // sibling that also consumes it.
    let by_priority = |a: &&RepoConfig, b: &&RepoConfig| {
        b.priority.cmp(&a.priority).then(a.name.cmp(&b.name))
    };
    let edges: BTreeMap<&str, BTreeSet<&str>> = repos
        .iter()
        .map(|r| (r.name.as_str(), r.consumes.iter().map(|s| s.as_str()).collect()))
        .collect();
    let mut consumers: BTreeMap<&str, usize> =
        repos.iter().map(|r| (r.name.as_str(), 0)).collect();
    for consumed in edges.values().flatten() {
        *consumers.get_mut(consumed).expect("dangling edges refused above") += 1;
    }
    let mut ready: Vec<&RepoConfig> = by_name
        .values()
        .copied()
        .filter(|r| consumers[r.name.as_str()] == 0)
        .collect();
    let mut ordered: Vec<&str> = Vec::with_capacity(repos.len());
    while !ready.is_empty() {
        ready.sort_by(by_priority);
        let next = ready.remove(0);
        ordered.push(next.name.as_str());
        for consumed in &edges[next.name.as_str()] {
            let n = consumers.get_mut(consumed).expect("dangling edges refused above");
            *n -= 1;
            if *n == 0 {
                ready.push(by_name[consumed]);
            }
        }
    }
    if let Some((name, _)) = consumers.iter().find(|(_, n)| **n > 0) {
        return Err(Error::Cycle { name: (*name).to_string() });
    }

    let pos: BTreeMap<String, usize> = ordered
        .into_iter()
        .enumerate()
        .map(|(i, n)| (n.to_string(), i))
        .collect();
    let mut out = repos;
    out.sort_by_key(|r| pos[&r.name]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, file: &str, body: &str) {
        std::fs::write(dir.join(file), body).unwrap();
    }

    fn remote(name: &str, priority: i64, consumes: &[&str]) -> RepoConfig {
        RepoConfig {
            name: name.into(),
            url: Some(format!("http://h/{name}")),
            tuf_root: Some(PathBuf::from("/t")),
            path: None,
            priority,
            enabled: true,
            consumes: consumes.iter().map(|s| (*s).to_string()).collect(),
            stream: None,
        }
    }

    #[test]
    fn missing_dir_is_no_repos_not_an_error() {
        let out = load_dir(Path::new("/nonexistent/repos.d")).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn loads_and_orders_by_consumes_over_priority() {
        let tmp = tempfile::tempdir().unwrap();
        // Priority deliberately favours Base; the consume edge must win.
        write(
            tmp.path(),
            "10-base.toml",
            "name = \"Base\"\nurl = \"http://h/Base\"\ntuf_root = \"/t/b\"\npriority = 99\n",
        );
        write(
            tmp.path(),
            "20-common.toml",
            "name = \"Common\"\nurl = \"http://h/Common\"\ntuf_root = \"/t/c\"\n\
             priority = 1\nconsumes = [\"Base\"]\n",
        );
        let chain = order(load_dir(tmp.path()).unwrap()).unwrap();
        let names: Vec<&str> = chain.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Common", "Base"]);
    }

    #[test]
    fn priority_orders_repos_with_no_edges() {
        let chain = order(vec![remote("A", 1, &[]), remote("B", 5, &[])]).unwrap();
        let names: Vec<&str> = chain.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["B", "A"]);
    }

    #[test]
    fn disabled_repo_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "10-base.toml",
            "name = \"Base\"\nurl = \"http://h/Base\"\ntuf_root = \"/t\"\nenabled = false\n",
        );
        assert!(load_dir(tmp.path()).unwrap().is_empty());
    }

    #[test]
    fn url_without_tuf_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "name = \"Base\"\nurl = \"http://h/Base\"\n");
        assert!(matches!(load_dir(tmp.path()), Err(Error::Invalid { .. })));
    }

    #[test]
    fn url_and_path_together_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "a.toml",
            "name = \"Base\"\nurl = \"http://h/B\"\ntuf_root = \"/t\"\npath = \"/r\"\n",
        );
        assert!(matches!(load_dir(tmp.path()), Err(Error::Invalid { .. })));
    }

    #[test]
    fn a_path_repo_with_a_trust_anchor_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "name = \"M\"\npath = \"/mnt/m\"\ntuf_root = \"/t\"\n");
        let e = load_dir(tmp.path()).unwrap_err().to_string();
        assert!(e.contains("tuf_root applies only to url repos"), "{e}");
    }

    #[test]
    fn dangling_consume_is_refused() {
        let err = order(vec![remote("Common", 0, &["Base"])]).unwrap_err();
        assert!(matches!(err, Error::DanglingConsume { .. }));
    }

    #[test]
    fn cyclic_consume_is_refused() {
        let err = order(vec![remote("A", 0, &["B"]), remote("B", 0, &["A"])]).unwrap_err();
        assert!(matches!(err, Error::Cycle { .. }));
    }

    #[test]
    fn duplicate_name_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "name = \"Base\"\npath = \"/r1\"\n");
        write(tmp.path(), "b.toml", "name = \"Base\"\npath = \"/r2\"\n");
        assert!(matches!(load_dir(tmp.path()), Err(Error::Duplicate { .. })));
    }

    #[test]
    fn transitive_consume_chain_orders_deepest_last() {
        let chain = order(vec![
            remote("Base", 0, &[]),
            remote("Common", 0, &["Base"]),
            remote("Apps", 0, &["Common"]),
        ])
        .unwrap();
        let names: Vec<&str> = chain.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Apps", "Common", "Base"]);
    }

    #[test]
    fn render_round_trips_through_load_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = remote("Common", 20, &["Base"]);
        write(tmp.path(), "20-common.toml", &render(&cfg).unwrap());
        write(
            tmp.path(),
            "10-base.toml",
            &render(&remote("Base", 10, &[])).unwrap(),
        );
        let loaded = load_dir(tmp.path()).unwrap();
        assert_eq!(loaded.iter().find(|r| r.name == "Common").unwrap(), &cfg);
    }

    #[test]
    fn render_quotes_a_value_that_would_otherwise_break_the_file() {
        let mut cfg = remote("Common", 0, &[]);
        cfg.tuf_root = Some(PathBuf::from("/t/od\"d"));
        let body = render(&cfg).unwrap();
        let parsed: RawRepo = toml::from_str(&body).unwrap();
        assert_eq!(parsed.tuf_root, cfg.tuf_root);
    }

    #[test]
    fn render_omits_the_fields_that_do_not_apply() {
        let body = render(&remote("Common", 20, &[])).unwrap();
        // A `path = ` alongside `url = ` is refused at load; never emit one.
        assert!(!body.contains("path ="), "{body}");
        assert!(!body.contains("consumes"), "{body}");
        assert!(body.contains("url ="), "{body}");
    }

    fn names(repos: &[RepoConfig]) -> Vec<&str> {
        repos.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn a_repo_consumed_twice_sits_below_both_consumers() {
        let chain = order(vec![
            remote("Apps", 0, &["Base", "Common"]),
            remote("Common", 0, &["Base"]),
            remote("Base", 0, &[]),
        ])
        .unwrap();
        assert_eq!(names(&chain), ["Apps", "Common", "Base"]);
    }

    #[test]
    fn diamond_order_does_not_depend_on_name_order() {
        let chain = order(vec![
            remote("Z", 0, &["A", "M"]),
            remote("M", 0, &["A"]),
            remote("A", 0, &[]),
        ])
        .unwrap();
        assert_eq!(names(&chain), ["Z", "M", "A"]);
    }

    #[test]
    fn diamond_ignores_a_high_priority_on_the_shared_repo() {
        let chain = order(vec![
            remote("Apps", 1, &["Base", "Common"]),
            remote("Common", 2, &["Base"]),
            remote("Base", 99, &[]),
            remote("Other", 50, &[]),
        ])
        .unwrap();
        assert_eq!(names(&chain), ["Other", "Apps", "Common", "Base"]);
    }

    #[test]
    fn self_consume_is_a_cycle() {
        let err = order(vec![remote("A", 0, &["A"])]).unwrap_err();
        assert!(matches!(err, Error::Cycle { .. }));
    }

    #[test]
    fn scan_dir_keeps_disabled_repos_and_their_paths() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "10-base.toml",
            "name = \"Base\"\nurl = \"http://h/Base\"\ntuf_root = \"/t\"\nenabled = false\n",
        );
        write(tmp.path(), "20-common.toml", &render(&remote("Common", 20, &[])).unwrap());
        let scanned = scan_dir(tmp.path()).unwrap();
        assert_eq!(scanned.len(), 2);
        let base = scanned.iter().find(|d| d.config.name == "Base").unwrap();
        assert!(!base.config.enabled);
        assert_eq!(base.path, tmp.path().join("10-base.toml"));
        // load_dir still hides it -- the two views differ on purpose.
        assert_eq!(load_dir(tmp.path()).unwrap().len(), 1);
    }

    #[test]
    fn scan_dir_tolerates_a_duplicate_name_load_dir_would_refuse() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "10-a.toml", "name = \"Base\"\npath = \"/r1\"\n");
        write(
            tmp.path(),
            "20-b.toml",
            "name = \"Base\"\npath = \"/r2\"\nenabled = false\n",
        );
        // Parking a repo by disabling a second copy must not wedge management.
        assert_eq!(scan_dir(tmp.path()).unwrap().len(), 2);
    }

    #[test]
    fn scan_dir_missing_dir_is_empty_not_an_error() {
        assert!(scan_dir(Path::new("/nonexistent/repos.d")).unwrap().is_empty());
    }

    #[test]
    fn unknown_field_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "name = \"Base\"\npath = \"/r\"\nmirror = \"x\"\n");
        assert!(matches!(load_dir(tmp.path()), Err(Error::Parse { .. })));
    }
}
