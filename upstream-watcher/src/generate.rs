//! Seeding generator: emit a watch-config from the registry so every
//! watchable recipe gets an entry (zero seeding drift), with only the
//! non-derivable curation supplied separately.
//!
//! The backend per recipe is mechanically inferred: a `github.com`
//! source url -> the GitHub backend; everything else -> Anitya keyed
//! by the recipe name (the default that holds for almost all
//! non-GitHub recipes); a source-less recipe -> skipped (synthetic).
//!
//! The judgment calls that inference cannot make -- the Anitya name
//! remaps (gnupg -> gnupg2, mpc -> libmpc, python -> python3.14), the
//! version tracks, the index fallback for what Anitya does not cover
//! (isl), and exclusions -- live in a separate overrides catalog that
//! merges on top. That catalog is the only hand-maintained, exported
//! piece; the generated config is regenerated freely (new recipes
//! appear automatically) and must not be hand-edited.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::bump;
use crate::error::Error;

/// One per-recipe override from the catalog. An explicit backend
/// (`index`/`anitya`/`github`) replaces the inferred one; `track`
/// and `watch=false` are applied on top.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    pub github: Option<String>,
    pub anitya: Option<String>,
    pub index: Option<String>,
    pub pattern: Option<String>,
    pub track: Option<String>,
    pub distro: Option<String>,
    /// `false` excludes the recipe from watching.
    pub watch: Option<bool>,
}

pub type Overrides = BTreeMap<String, Override>;

/// Parse an overrides catalog (a TOML table keyed by recipe name).
pub fn parse_overrides(text: &str, path: &Path) -> Result<Overrides, Error> {
    toml::from_str(text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })
}

/// Load an overrides catalog from disk. A missing file is an empty
/// catalog (generation with no curation is valid).
pub fn load_overrides(path: &Path) -> Result<Overrides, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_overrides(&text, path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Overrides::new()),
        Err(source) => Err(Error::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenKind {
    Github(String),
    /// A crates.io crate, inferred from a crates.io / static.crates.io source
    /// URL. The string is the crate name.
    CratesIo(String),
    Anitya { distro: Option<String>, package: String },
    Index { url: String, pattern: Option<String> },
    /// Deliberately excluded (`watch = false`). Recorded in the
    /// config's `exclude` list so it does not read as drift.
    Excluded,
    /// Unwatchable: source-less synthetic, or no readable recipe. The
    /// string is the reason.
    Skipped(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenEntry {
    pub name: String,
    pub kind: GenKind,
    pub track: Option<String>,
}

/// Generate one [`GenEntry`] per recipe directory under
/// `recipe_root`, merging `overrides`. Sorted by name.
pub fn generate(recipe_root: &Path, overrides: &Overrides) -> Result<Vec<GenEntry>, Error> {
    let mut names: Vec<String> = Vec::new();
    let dir = std::fs::read_dir(recipe_root).map_err(|source| Error::Read {
        path: recipe_root.to_path_buf(),
        source,
    })?;
    for entry in dir {
        let entry = entry.map_err(|source| Error::Read {
            path: recipe_root.to_path_buf(),
            source,
        })?;
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();

    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let ov = overrides.get(&name);
        let track = ov.and_then(|o| o.track.clone());
        let kind = if ov.and_then(|o| o.watch) == Some(false) {
            GenKind::Excluded
        } else if let Some(kind) = explicit_backend(ov) {
            kind
        } else {
            infer(recipe_root, &name)?
        };
        out.push(GenEntry { name, kind, track });
    }
    Ok(out)
}

fn explicit_backend(ov: Option<&Override>) -> Option<GenKind> {
    let ov = ov?;
    if let Some(url) = &ov.index {
        Some(GenKind::Index {
            url: url.clone(),
            pattern: ov.pattern.clone(),
        })
    } else if let Some(package) = &ov.anitya {
        Some(GenKind::Anitya {
            distro: ov.distro.clone(),
            package: package.clone(),
        })
    } else {
        ov.github.clone().map(GenKind::Github)
    }
}

/// Infer a backend for a recipe from its source URL: github.com -> GitHub,
/// else Anitya by name; source-less / unreadable -> Skipped. Reused by the
/// on-demand `bump` subcommand to bump a recipe given only its name.
pub fn infer(recipe_root: &Path, name: &str) -> Result<GenKind, Error> {
    let recipe = bump::recipe_path(&recipe_root.join(name));
    let text = match std::fs::read_to_string(&recipe) {
        Ok(t) => t,
        Err(_) => return Ok(GenKind::Skipped("no readable recipe.toml".into())),
    };
    match bump::primary_source_url(&text, &recipe)? {
        None => Ok(GenKind::Skipped("source-less (synthetic package)".into())),
        Some(url) => Ok(if let Some(repo) = github_repo(&url) {
            GenKind::Github(repo)
        } else if let Some(crate_name) = cratesio_crate(&url) {
            GenKind::CratesIo(crate_name)
        } else {
            GenKind::Anitya {
                distro: None,
                package: name.to_string(),
            }
        }),
    }
}

/// The crate name from a crates.io / static.crates.io source url, else `None`.
/// Handles the API download form
/// (`https://crates.io/api/v1/crates/<name>/<ver>/download`) and the static
/// CDN forms (`https://static.crates.io/crates/<name>/...`).
fn cratesio_crate(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://crates.io/api/v1/crates/")
        .or_else(|| url.strip_prefix("https://static.crates.io/crates/"))
        .or_else(|| url.strip_prefix("https://crates.io/crates/"))?;
    let name = rest.split('/').find(|s| !s.is_empty())?;
    Some(name.to_string())
}

/// `OWNER/REPO` from a github.com source url, else `None`.
fn github_repo(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("http://github.com/"))?;
    let mut seg = rest.split('/').filter(|s| !s.is_empty());
    let owner = seg.next()?;
    let repo = seg.next()?;
    Some(format!("{owner}/{repo}"))
}

/// Render a complete watch-config: a "do not edit" header, the
/// deployment block, a skipped-summary comment, and an `[[upstream]]`
/// block per watched recipe.
pub fn render(header: &Header, entries: &[GenEntry]) -> String {
    let mut s = String::new();
    s.push_str("# GENERATED by `upstream-watcher gen-config` -- do not edit.\n");
    s.push_str("# Curation (name remaps, tracks, index fallbacks, exclusions)\n");
    s.push_str("# lives in the overrides catalog; regenerate to refresh.\n\n");
    s.push_str(&header.render());

    let excluded: Vec<&str> = entries
        .iter()
        .filter(|e| e.kind == GenKind::Excluded)
        .map(|e| e.name.as_str())
        .collect();
    if !excluded.is_empty() {
        let list = excluded
            .iter()
            .map(|n| quote(n))
            .collect::<Vec<_>>()
            .join(", ");
        s.push_str(&format!("exclude = [{list}]\n"));
    }

    let skipped: Vec<&GenEntry> = entries
        .iter()
        .filter(|e| matches!(e.kind, GenKind::Skipped(_)))
        .collect();
    if !skipped.is_empty() {
        s.push_str(&format!("\n# unwatchable ({}):\n", skipped.len()));
        for e in &skipped {
            if let GenKind::Skipped(reason) = &e.kind {
                s.push_str(&format!("#   {} -- {reason}\n", e.name));
            }
        }
    }

    for e in entries {
        if matches!(e.kind, GenKind::Skipped(_) | GenKind::Excluded) {
            continue;
        }
        s.push_str("\n[[upstream]]\n");
        s.push_str(&format!("name = {}\n", quote(&e.name)));
        match &e.kind {
            GenKind::Github(repo) => s.push_str(&format!("github = {}\n", quote(repo))),
            GenKind::CratesIo(crate_name) => {
                s.push_str(&format!("crates = {}\n", quote(crate_name)))
            }
            GenKind::Anitya { distro, package } => {
                s.push_str(&format!("anitya = {}\n", quote(package)));
                if let Some(d) = distro {
                    s.push_str(&format!("distro = {}\n", quote(d)));
                }
            }
            GenKind::Index { url, pattern } => {
                s.push_str(&format!("index = {}\n", quote(url)));
                if let Some(p) = pattern {
                    s.push_str(&format!("pattern = {}\n", quote(p)));
                }
            }
            GenKind::Skipped(_) | GenKind::Excluded => unreachable!(),
        }
        if let Some(t) = &e.track {
            s.push_str(&format!("track = {}\n", quote(t)));
        }
    }
    s
}

/// The per-deployment watch-config header.
#[derive(Debug, Clone)]
pub struct Header {
    pub state_root: Option<String>,
    pub recipe_root: String,
    pub closure: String,
    pub designer_mcp: String,
    pub poll_interval: Option<u64>,
}

impl Header {
    fn render(&self) -> String {
        let mut s = String::new();
        if let Some(sr) = &self.state_root {
            s.push_str(&format!("state_root = {}\n", quote(sr)));
        }
        s.push_str(&format!("recipe_root = {}\n", quote(&self.recipe_root)));
        s.push_str(&format!("closure = {}\n", quote(&self.closure)));
        s.push_str(&format!("designer_mcp = {}\n", quote(&self.designer_mcp)));
        if let Some(pi) = self.poll_interval {
            s.push_str(&format!("poll_interval = {pi}\n"));
        }
        s
    }
}

/// Minimal TOML basic-string quoting (escapes `\` and `"`).
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn quote_escapes_backslash_and_doublequote() {
        // Deleting either match arm leaves the metacharacter unescaped.
        assert_eq!(quote(r"a\b"), r#""a\\b""#);
        assert_eq!(quote("a\"b"), r#""a\"b""#);
        assert_eq!(quote("plain"), r#""plain""#);
    }

    fn plant(root: &Path, name: &str, body: &str) {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("recipe.toml"), body).unwrap();
    }

    fn registry() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let root = dir.path();
        plant(
            root,
            "rhash",
            "[recipe]\nname=\"rhash\"\nversion=\"1.4.6\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/rhash/RHash/archive/refs/tags/v1.4.6.tar.gz\"\nsha256=\"0\"\n",
        );
        plant(
            root,
            "zlib",
            "[recipe]\nname=\"zlib\"\nversion=\"1.3\"\nrelease=1\n\n[[source]]\nurl=\"https://zlib.net/zlib-1.3.tar.gz\"\nsha256=\"0\"\n",
        );
        plant(
            root,
            "gnupg",
            "[recipe]\nname=\"gnupg\"\nversion=\"2.4.9\"\nrelease=1\n\n[[source]]\nurl=\"https://gnupg.org/ftp/gcrypt/gnupg/gnupg-2.4.9.tar.bz2\"\nsha256=\"0\"\n",
        );
        plant(
            root,
            "isl",
            "[recipe]\nname=\"isl\"\nversion=\"0.27\"\nrelease=1\n\n[[source]]\nurl=\"https://libisl.sourceforge.io/isl-0.27.tar.xz\"\nsha256=\"0\"\n",
        );
        plant(root, "filesystem", "[recipe]\nname=\"filesystem\"\nversion=\"1\"\nrelease=1\n");
        dir
    }

    fn overrides() -> Overrides {
        parse_overrides(
            "[gnupg]\nanitya = \"gnupg2\"\ntrack = \"return v.minor % 2 == 0\"\n\n[isl]\nindex = \"https://libisl.sourceforge.io/\"\n\n[zlib]\nwatch = false\n",
            Path::new("ov.toml"),
        )
        .unwrap()
    }

    #[test]
    fn infers_github_from_a_github_source_url() {
        let dir = registry();
        let entries = generate(dir.path(), &Overrides::new()).unwrap();
        let rhash = entries.iter().find(|e| e.name == "rhash").unwrap();
        assert_eq!(rhash.kind, GenKind::Github("rhash/RHash".into()));
    }

    #[test]
    fn defaults_non_github_to_anitya_by_recipe_name() {
        let dir = registry();
        let entries = generate(dir.path(), &Overrides::new()).unwrap();
        let zlib = entries.iter().find(|e| e.name == "zlib").unwrap();
        assert_eq!(
            zlib.kind,
            GenKind::Anitya {
                distro: None,
                package: "zlib".into()
            }
        );
    }

    #[test]
    fn source_less_recipe_is_skipped() {
        let dir = registry();
        let entries = generate(dir.path(), &Overrides::new()).unwrap();
        let fs = entries.iter().find(|e| e.name == "filesystem").unwrap();
        assert!(matches!(fs.kind, GenKind::Skipped(_)));
    }

    #[test]
    fn overrides_remap_track_index_and_exclude() {
        let dir = registry();
        let entries = generate(dir.path(), &overrides()).unwrap();
        let gnupg = entries.iter().find(|e| e.name == "gnupg").unwrap();
        assert_eq!(
            gnupg.kind,
            GenKind::Anitya {
                distro: None,
                package: "gnupg2".into()
            }
        );
        assert_eq!(gnupg.track.as_deref(), Some("return v.minor % 2 == 0"));

        let isl = entries.iter().find(|e| e.name == "isl").unwrap();
        assert!(matches!(isl.kind, GenKind::Index { .. }));

        let zlib = entries.iter().find(|e| e.name == "zlib").unwrap();
        assert_eq!(zlib.kind, GenKind::Excluded);
    }

    #[test]
    fn rendered_config_parses_back_and_zeroes_drift() {
        let dir = registry();
        let entries = generate(dir.path(), &overrides()).unwrap();
        let header = Header {
            state_root: Some("/var/lib/uw".into()),
            recipe_root: dir.path().display().to_string(),
            closure: "upstream-bumps".into(),
            designer_mcp: "designer-mcp serve /data/designer".into(),
            poll_interval: Some(21600),
        };
        let toml = render(&header, &entries);
        // Re-parse through the real watch-config parser.
        let set = crate::watchfile::parse(&toml, Path::new("gen.toml")).unwrap();
        // rhash, gnupg, isl watched; zlib excluded, filesystem skipped.
        let names: Vec<&str> = set.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["gnupg", "isl", "rhash"]);
        // Coverage against the same registry: zero drift -- zlib is
        // excluded (not drift), filesystem is unwatchable.
        let cov = crate::watchfile::coverage(&set).unwrap().unwrap();
        assert!(cov.drift.is_empty(), "drift: {:?}", cov.drift);
        assert_eq!(cov.excluded, vec!["zlib"]);
        assert_eq!(cov.unwatchable, vec!["filesystem"]);
    }

    #[test]
    fn github_repo_extraction() {
        assert_eq!(
            github_repo("https://github.com/rhash/RHash/archive/v1.tar.gz").as_deref(),
            Some("rhash/RHash")
        );
        assert_eq!(github_repo("https://gnupg.org/x.tar.gz"), None);
    }

    #[test]
    fn cratesio_crate_extraction() {
        assert_eq!(
            cratesio_crate("https://crates.io/api/v1/crates/serde/1.0.200/download").as_deref(),
            Some("serde")
        );
        assert_eq!(
            cratesio_crate("https://static.crates.io/crates/serde/serde-1.0.200.crate").as_deref(),
            Some("serde")
        );
        // A hyphenated crate name survives.
        assert_eq!(
            cratesio_crate("https://static.crates.io/crates/cfg-if/cfg-if-1.0.0.crate").as_deref(),
            Some("cfg-if")
        );
        assert_eq!(cratesio_crate("https://github.com/x/y/z.tar.gz"), None);
        assert_eq!(cratesio_crate("https://gnupg.org/x.tar.gz"), None);
    }
}
