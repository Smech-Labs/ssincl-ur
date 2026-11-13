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
//! Local pin overrides (`/etc/pkg/pins.d`) are proposed in
//! docs/design/downgrades.md, not built.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const DEFAULT_REPOS_DIR: &str = "/etc/pkg/repos.d";

/// One drop-in's repo. Parsed only through [`scan_dir`], which validates it;
/// a config deserialized any other way has skipped that check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tuf_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub priority: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Repos this one sits on top of. Operator-asserted here; the repo's own
    /// signed metadata is authoritative when it carries the edge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumes: Vec<String>,
    /// The product line this repo belongs to, as it attested at add time.
    /// Recorded so `repo list` and the mixed-chain check work without a
    /// fetch; the repo's own signed pin file stays authoritative.
    ///
    /// Unknown fields are denied, so a drop-in carrying this key is rejected
    /// outright by a `pkg` that predates it. Writing it therefore requires the
    /// client to be updated before the config is -- which is the order an
    /// image gives you for free, since both ship together. Omitted when
    /// absent, so a stream-less drop-in is byte-identical to an older one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    /// The public URL a `url` repo is published at, when `url` is a mirror
    /// of it. What an SBOM credits and points provenance under; `url` stays
    /// where packages are fetched from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    /// The organisation that publishes this repo, as an SBOM names its supplier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
    /// Usable only through `pkg provenance --with-extra-repo`: [`load_dir`]
    /// never returns it, enabled or not, so no install, upgrade or
    /// `--repos-dir` chain resolves from it. For a build floor whose packages
    /// are provenance inputs and must never land on a machine.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provenance_only: bool,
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

impl RepoConfig {
    /// Whether this repo takes part in the chain every command except
    /// `pkg provenance --with-extra-repo` resolves from.
    pub fn in_chain(&self) -> bool {
        self.enabled && !self.provenance_only
    }

    /// The URL documents name this repo by: `canonical_url`, else `url`.
    pub fn public_url(&self) -> Option<&str> {
        self.canonical_url.as_deref().or(self.url.as_deref()).map(|u| u.trim_end_matches('/'))
    }
}

/// The SBOM identity keys, checked the same for a drop-in and a descriptor entry.
pub fn check_identity(
    url: Option<&str>,
    canonical_url: Option<&str>,
    supplier: Option<&str>,
) -> Result<(), String> {
    if let Some(c) = canonical_url {
        if url.is_none() {
            return Err("canonical_url applies only to url repos".into());
        }
        if !(c.starts_with("https://") || c.starts_with("http://")) {
            return Err(format!("canonical_url {c:?} is not an http(s) URL"));
        }
    }
    if supplier.is_some_and(|s| s.trim().is_empty()) {
        return Err("supplier must not be empty".into());
    }
    Ok(())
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
        let config = read_file(&path)?;
        out.push(DropIn { path, config });
    }
    Ok(out)
}

/// One drop-in file, parsed and validated the same way [`scan_dir`] does.
pub fn read_file(path: &Path) -> Result<RepoConfig, Error> {
    let bytes = std::fs::read_to_string(path)
        .map_err(|source| Error::Io { path: path.to_path_buf(), source })?;
    let config: RepoConfig = toml::from_str(&bytes)
        .map_err(|source| Error::Parse { path: path.to_path_buf(), source })?;
    validate(&config, path)?;
    Ok(config)
}

/// Render a drop-in file body. Goes through serde rather than string
/// formatting so a name or path carrying a quote cannot produce a file that
/// no longer parses back.
pub fn render(cfg: &RepoConfig) -> Result<String, Error> {
    toml::to_string(cfg).map_err(|e| Error::Invalid {
        path: PathBuf::from(&cfg.name),
        msg: format!("cannot render repo config: {e}"),
    })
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
    let mut out = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for DropIn { config, .. } in scan_dir(dir)? {
        if !config.in_chain() {
            continue;
        }
        if !seen.insert(config.name.clone()) {
            return Err(Error::Duplicate { name: config.name });
        }
        out.push(config);
    }
    Ok(out)
}

fn validate(raw: &RepoConfig, path: &Path) -> Result<(), Error> {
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
    check_identity(raw.url.as_deref(), raw.canonical_url.as_deref(), raw.supplier.as_deref())
        .map_err(|m| bad(&m))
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
            provenance_only: false,
            canonical_url: None,
            supplier: None,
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

    // Enabled and sitting in repos.d, it still never joins a chain.
    #[test]
    fn a_provenance_only_repo_is_never_loaded() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "90-br.toml",
            "name = \"Buildroot-6.4\"\nurl = \"http://h/Buildroot-6.4\"\ntuf_root = \"/t\"\n\
             enabled = true\nprovenance_only = true\n",
        );
        write(tmp.path(), "10-base.toml", &render(&remote("Base", 0, &[])).unwrap());
        let names: Vec<String> = load_dir(tmp.path()).unwrap().into_iter().map(|r| r.name).collect();
        assert_eq!(names, ["Base"]);
        assert!(read_file(&tmp.path().join("90-br.toml")).unwrap().provenance_only);
    }

    #[test]
    fn an_ordinary_drop_in_renders_without_provenance_only() {
        assert!(!render(&remote("Base", 0, &[])).unwrap().contains("provenance_only"));
    }

    #[test]
    fn url_without_tuf_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "name = \"Base\"\nurl = \"http://h/Base\"\n");
        assert!(matches!(load_dir(tmp.path()), Err(Error::Invalid { .. })));
    }

    #[test]
    fn a_mirror_is_named_by_its_canonical_url() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "a.toml",
            "name = \"Base\"\nurl = \"http://mirror.lan/Base\"\ntuf_root = \"/t\"\n\
             canonical_url = \"https://pub.example/Base/\"\nsupplier = \"The Example Project\"\n",
        );
        let cfg = &load_dir(tmp.path()).unwrap()[0];
        assert_eq!(cfg.public_url(), Some("https://pub.example/Base"));
        assert_eq!(cfg.supplier.as_deref(), Some("The Example Project"));
        assert_eq!(read_file(&tmp.path().join("a.toml")).unwrap(), toml::from_str(&render(cfg).unwrap()).unwrap());
    }

    #[test]
    fn identity_keys_are_checked() {
        for (extra, want) in [
            ("canonical_url = \"pub.example/Base\"\n", "not an http(s) URL"),
            ("supplier = \" \"\n", "supplier must not be empty"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            write(tmp.path(), "a.toml", &format!("name = \"B\"\nurl = \"http://h/B\"\ntuf_root = \"/t\"\n{extra}"));
            let e = load_dir(tmp.path()).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "name = \"B\"\npath = \"/r\"\ncanonical_url = \"https://p/B\"\n");
        let e = load_dir(tmp.path()).unwrap_err().to_string();
        assert!(e.contains("only to url repos"), "{e}");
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
        let parsed: RepoConfig = toml::from_str(&body).unwrap();
        assert_eq!(parsed.tuf_root, cfg.tuf_root);
    }

    #[test]
    fn a_drop_in_renders_back_to_its_own_bytes() {
        let full = "name = \"Common\"\nurl = \"http://h/Common\"\ntuf_root = \"/t\"\n\
                    priority = 20\nenabled = false\nconsumes = [\"Base\"]\nstream = \"Sandcastle\"\n";
        let bare = "name = \"Base\"\npath = \"/srv/Base\"\npriority = 0\nenabled = true\n";
        for body in [full, bare] {
            let parsed: RepoConfig = toml::from_str(body).unwrap();
            assert_eq!(render(&parsed).unwrap(), body);
        }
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
