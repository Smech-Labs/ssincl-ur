//! `Cargo.lock` parsing. The lockfile is an exhaustive, content-addressed
//! manifest of every crate in a build graph: for each `[[package]]`, a name,
//! version, source, checksum, and the names of its direct dependencies. The
//! engine builds every crate the lockfile names; the top (source-less) entry
//! is the tool being built.

use serde::Deserialize;

use crate::error::Error;

#[derive(Debug, Deserialize)]
struct RawLock {
    #[serde(default, rename = "package")]
    package: Vec<RawPackage>,
}

#[derive(Debug, Deserialize)]
struct RawPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

/// Where a locked crate's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrateSource {
    /// A crates.io registry crate (`registry+https://...`), pinned by checksum.
    Registry,
    /// A source-less lock entry: the workspace/tool crate being built.
    Local,
}

/// A parsed reference from a package's `dependencies` list. Cargo writes a
/// bare `"name"` when the name is unambiguous, `"name version"` when several
/// versions are locked, and `"name version (source)"` to fully qualify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepRef {
    pub name: String,
    pub version: Option<String>,
}

/// One `[[package]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedCrate {
    pub name: String,
    pub version: String,
    pub source: CrateSource,
    pub checksum: Option<String>,
    pub deps: Vec<DepRef>,
}

/// Parse a `Cargo.lock` into locked crates, rejecting any non-registry source.
pub fn parse(s: &str) -> Result<Vec<LockedCrate>, Error> {
    let raw: RawLock = toml::from_str(s).map_err(|e| Error::Parse(e.to_string()))?;
    raw.package.into_iter().map(classify).collect()
}

fn classify(p: RawPackage) -> Result<LockedCrate, Error> {
    let source = match p.source.as_deref() {
        None => CrateSource::Local,
        Some(s) if s.starts_with("registry+") => CrateSource::Registry,
        Some(s) => {
            return Err(Error::UnsupportedSource {
                name: p.name,
                source_uri: s.to_string(),
            });
        }
    };
    let deps = p.dependencies.iter().map(|d| parse_dep_ref(d)).collect();
    Ok(LockedCrate {
        name: p.name,
        version: p.version,
        source,
        checksum: p.checksum,
        deps,
    })
}

/// Split a `dependencies` entry into a name and optional version. The optional
/// third `(source)` token is ignored -- resolution is by (name, version).
fn parse_dep_ref(s: &str) -> DepRef {
    let mut it = s.split_whitespace();
    let name = it.next().unwrap_or("").to_string();
    // A second token is a version only if it looks like one (starts with a
    // digit); a `(source)` with no version never trips this.
    let version = it
        .next()
        .filter(|t| t.starts_with(|c: char| c.is_ascii_digit()))
        .map(str::to_string);
    DepRef { name, version }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_registry_and_local_and_dep_forms() {
        let lock = r#"
version = 4

[[package]]
name = "cool-tool"
version = "0.1.0"
dependencies = [
    "serde",
]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aabbccdd"
dependencies = [
    "serde_derive 1.0.200",
]

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "eeff0011"
"#;
        let crates = parse(lock).expect("parses");
        assert_eq!(crates.len(), 3);
        assert_eq!(crates[0].source, CrateSource::Local);
        assert_eq!(crates[0].deps, vec![DepRef { name: "serde".into(), version: None }]);
        assert_eq!(crates[1].source, CrateSource::Registry);
        assert_eq!(crates[1].checksum.as_deref(), Some("aabbccdd"));
        assert_eq!(
            crates[1].deps,
            vec![DepRef { name: "serde_derive".into(), version: Some("1.0.200".into()) }]
        );
    }

    #[test]
    fn rejects_git_and_path_sources() {
        let lock = r#"
[[package]]
name = "sketchy"
version = "0.1.0"
source = "git+https://example.com/sketchy?rev=abc#abc123"
"#;
        let err = parse(lock).unwrap_err();
        assert!(matches!(err, Error::UnsupportedSource { .. }), "got: {err:?}");
    }

    #[test]
    fn dep_ref_ignores_paren_source_without_version() {
        assert_eq!(
            parse_dep_ref("serde (registry+https://x)"),
            DepRef { name: "serde".into(), version: None }
        );
        assert_eq!(
            parse_dep_ref("serde 1.0.200 (registry+https://x)"),
            DepRef { name: "serde".into(), version: Some("1.0.200".into()) }
        );
    }
}
