//! Backend inference for a registry recipe from its primary source url,
//! used by reconcile when it first tracks a recipe and by the on-demand
//! `bump` subcommand.

use std::path::Path;

use crate::bump;
use crate::error::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenKind {
    Github(String),
    /// A crates.io crate, inferred from a crates.io / static.crates.io source
    /// URL. The string is the crate name.
    CratesIo(String),
    /// A CPAN distribution, inferred from an `/authors/id/` source URL. The
    /// string is the distribution name (`File-ShareDir-Install`).
    MetaCpan(String),
    Anitya { distro: Option<String>, package: String },
    Index { url: String, pattern: Option<String> },
    /// Unwatchable: source-less synthetic, or no readable recipe. The
    /// string is the reason.
    Skipped(String),
}

/// Infer a backend for a recipe from its source URL: github.com -> GitHub,
/// crates.io -> CratesIo, a known vendor directory-listing host -> Index,
/// else Anitya by name; source-less / unreadable -> Skipped. Reused by the
/// on-demand `bump` subcommand to bump a recipe given only its name.
pub fn infer(recipe_root: &Path, name: &str) -> Result<GenKind, Error> {
    let recipe = bump::recipe_path(&recipe_root.join(name));
    let text = match bump::read_recipe_text(&recipe_root.join(name)) {
        Ok(t) => t,
        Err(_) => return Ok(GenKind::Skipped("no readable recipe.toml or spk/".into())),
    };
    match bump::primary_source_url(&text, &recipe)? {
        None => Ok(GenKind::Skipped("source-less (synthetic package)".into())),
        Some(url) => Ok(if let Some(repo) = github_repo(&url) {
            GenKind::Github(repo)
        } else if let Some(crate_name) = cratesio_crate(&url) {
            GenKind::CratesIo(crate_name)
        } else if let Some(distribution) = cpan_distribution(&url) {
            GenKind::MetaCpan(distribution)
        } else if let Some(index_url) = vendor_index_url(&url) {
            GenKind::Index {
                url: index_url,
                pattern: None,
            }
        } else {
            GenKind::Anitya {
                distro: None,
                package: name.to_string(),
            }
        }),
    }
}

/// Source-url prefixes for vendor archive hosts that release.monitoring.org
/// (Anitya) has no reliable Fedora tie for -- x.org, xfce.org, GNOME, and
/// the Debian source pool -- but that publish every release as a plain
/// directory listing the `index` backend already knows how to poll (see
/// `isl`, the hand-curated precedent this generalizes). A recipe under one
/// of these hosts needs no per-package override: the index target is the
/// source url's own parent directory and the version pattern auto-derives
/// from the recipe's current filename (`index::derive_pattern`).
const VENDOR_INDEX_PREFIXES: &[&str] = &[
    "https://mirror.csclub.uwaterloo.ca/x.org/individual/",
    "https://xorg.freedesktop.org/archive/individual/",
    "https://archive.xfce.org/",
    "https://download.gnome.org/sources/",
    "https://deb.debian.org/debian/pool/",
];

/// The parent-directory listing url for a source url under one of
/// [`VENDOR_INDEX_PREFIXES`], else `None`.
fn vendor_index_url(url: &str) -> Option<String> {
    if !VENDOR_INDEX_PREFIXES.iter().any(|p| url.starts_with(p)) {
        return None;
    }
    let (parent, _filename) = url.rsplit_once('/')?;
    Some(format!("{parent}/"))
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

/// The distribution name from a CPAN source url, else `None`.
///
/// Keyed on the `/authors/id/` path segment rather than a host list: that
/// layout IS CPAN, and every mirror reproduces it (`cpan.metacpan.org`,
/// `www.cpan.org`, a kernel.org or university mirror under some `/CPAN/`
/// prefix). Matching the path keeps a recipe pinned to a mirror watchable
/// without enumerating mirrors.
///
/// The distribution is the archive filename with its version and suffix
/// removed -- `File-ShareDir-Install-0.14.tar.gz` -> `File-ShareDir-Install`.
/// The split is at the LAST `-` followed by a digit, because distribution
/// names contain hyphens too and some carry digits of their own
/// (`Algorithm-C3`, `Class-C3-XS`).
fn cpan_distribution(url: &str) -> Option<String> {
    if !url.contains("/authors/id/") {
        return None;
    }
    let filename = url.rsplit('/').find(|s| !s.is_empty())?;
    let stem = ARCHIVE_SUFFIXES
        .iter()
        .find_map(|s| filename.strip_suffix(s))
        .unwrap_or(filename);
    let cut = stem
        .match_indices('-')
        .rfind(|(i, _)| stem[i + 1..].starts_with(|c: char| c.is_ascii_digit()))
        .map(|(i, _)| i)?;
    let dist = &stem[..cut];
    (!dist.is_empty()).then(|| dist.to_string())
}

/// Archive suffixes seen on CPAN, longest-first so `.tar.gz` wins over `.gz`.
const ARCHIVE_SUFFIXES: &[&str] = &[".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip"];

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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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
        plant(
            root,
            "libX11",
            "[recipe]\nname=\"libX11\"\nversion=\"1.8.7\"\nrelease=1\n\n[[source]]\nurl=\"https://mirror.csclub.uwaterloo.ca/x.org/individual/lib/libX11-1.8.7.tar.gz\"\nsha256=\"0\"\n",
        );
        dir
    }

    #[test]
    fn infers_github_from_a_github_source_url() {
        let dir = registry();
        assert_eq!(infer(dir.path(), "rhash").unwrap(), GenKind::Github("rhash/RHash".into()));
    }

    #[test]
    fn defaults_non_github_to_anitya_by_recipe_name() {
        let dir = registry();
        assert_eq!(
            infer(dir.path(), "zlib").unwrap(),
            GenKind::Anitya {
                distro: None,
                package: "zlib".into()
            }
        );
    }

    #[test]
    fn infers_index_for_a_known_vendor_directory_listing() {
        let dir = registry();
        assert_eq!(
            infer(dir.path(), "libX11").unwrap(),
            GenKind::Index {
                url: "https://mirror.csclub.uwaterloo.ca/x.org/individual/lib/".into(),
                pattern: None,
            }
        );
    }

    #[test]
    fn source_less_recipe_is_skipped() {
        let dir = registry();
        assert!(matches!(infer(dir.path(), "filesystem").unwrap(), GenKind::Skipped(_)));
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

    #[test]
    fn cpan_distribution_extraction() {
        // The five perl modules in the tree, verbatim from their recipes.
        for (url, want) in [
            (
                "https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Class-Inspector-1.36.tar.gz",
                "Class-Inspector",
            ),
            (
                "https://cpan.metacpan.org/authors/id/E/ET/ETHER/File-ShareDir-Install-0.14.tar.gz",
                "File-ShareDir-Install",
            ),
            (
                "https://cpan.metacpan.org/authors/id/R/RE/REHSACK/File-ShareDir-1.118.tar.gz",
                "File-ShareDir",
            ),
            (
                "https://cpan.metacpan.org/authors/id/T/TO/TODDR/XML-Parser-2.59.tar.gz",
                "XML-Parser",
            ),
            (
                "https://cpan.metacpan.org/authors/id/W/WB/WBRASWELL/Parse-Yapp-1.21.tar.gz",
                "Parse-Yapp",
            ),
        ] {
            assert_eq!(cpan_distribution(url).as_deref(), Some(want), "{url}");
        }
    }

    #[test]
    fn cpan_distribution_keys_on_the_layout_not_the_host() {
        // Any CPAN mirror reproduces /authors/id/.
        assert_eq!(
            cpan_distribution("https://mirrors.kernel.org/CPAN/authors/id/E/ET/ETHER/Try-Tiny-0.31.tar.gz")
                .as_deref(),
            Some("Try-Tiny")
        );
        assert_eq!(
            cpan_distribution("http://www.cpan.org/authors/id/L/LE/LEONT/Module-Build-0.4234.tar.gz")
                .as_deref(),
            Some("Module-Build")
        );
        // Not CPAN: no /authors/id/ segment.
        assert_eq!(cpan_distribution("https://gnupg.org/ftp/gcrypt/x-1.0.tar.gz"), None);
        assert_eq!(cpan_distribution("https://github.com/x/y/v1.tar.gz"), None);
    }

    #[test]
    fn cpan_distribution_splits_at_the_last_version_hyphen() {
        // Digits inside the distribution name must not end the split early.
        assert_eq!(
            cpan_distribution("https://cpan.metacpan.org/authors/id/H/HA/HAARG/Class-C3-XS-0.15.tar.gz")
                .as_deref(),
            Some("Class-C3-XS")
        );
        assert_eq!(
            cpan_distribution("https://cpan.metacpan.org/authors/id/F/FE/FELIPE/Algorithm-C3-0.11.tar.gz")
                .as_deref(),
            Some("Algorithm-C3")
        );
        // Other archive suffixes CPAN carries.
        assert_eq!(
            cpan_distribution("https://cpan.metacpan.org/authors/id/X/XX/XX/Foo-Bar-1.2.tar.bz2")
                .as_deref(),
            Some("Foo-Bar")
        );
        assert_eq!(
            cpan_distribution("https://cpan.metacpan.org/authors/id/X/XX/XX/Foo-1.2.tgz").as_deref(),
            Some("Foo")
        );
        // A filename with no version to split on is not a distribution.
        assert_eq!(
            cpan_distribution("https://cpan.metacpan.org/authors/id/X/XX/XX/CHECKSUMS"),
            None
        );
    }

    #[test]
    fn vendor_index_url_matches_known_hosts() {
        assert_eq!(
            vendor_index_url(
                "https://mirror.csclub.uwaterloo.ca/x.org/individual/lib/libX11-1.8.7.tar.gz"
            )
            .as_deref(),
            Some("https://mirror.csclub.uwaterloo.ca/x.org/individual/lib/")
        );
        assert_eq!(
            vendor_index_url("https://xorg.freedesktop.org/archive/individual/lib/libXpresent-1.0.1.tar.xz").as_deref(),
            Some("https://xorg.freedesktop.org/archive/individual/lib/")
        );
        assert_eq!(
            vendor_index_url("https://archive.xfce.org/xfce/4.20/src/thunar-4.20.0.tar.bz2")
                .as_deref(),
            Some("https://archive.xfce.org/xfce/4.20/src/")
        );
        assert_eq!(
            vendor_index_url(
                "https://download.gnome.org/sources/glib/2.88/glib-2.88.2.tar.xz"
            )
            .as_deref(),
            Some("https://download.gnome.org/sources/glib/2.88/")
        );
        assert_eq!(
            vendor_index_url(
                "https://deb.debian.org/debian/pool/main/f/fontconfig/fontconfig_2.17.1.orig.tar.gz"
            )
            .as_deref(),
            Some("https://deb.debian.org/debian/pool/main/f/fontconfig/")
        );
    }

    #[test]
    fn vendor_index_url_none_for_unrecognized_host() {
        assert_eq!(vendor_index_url("https://gnupg.org/ftp/gcrypt/gnupg/gnupg-2.4.9.tar.bz2"), None);
        assert_eq!(vendor_index_url("https://github.com/x/y/z.tar.gz"), None);
    }
}
