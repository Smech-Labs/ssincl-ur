//! Deterministic upstream-URL convention table.
//!
//! Given a package name + version (and a caller-picked ecosystem),
//! expand the well-known mirror templates into candidate tarball URLs.
//! Templates are deterministic string expansion ONLY -- deciding which
//! ecosystem a package belongs to, and which version is current, is
//! inference the LLM does. The resolver never guesses the ecosystem.
//!
//! Every candidate carries a `verify` hint matching how that mirror
//! ships integrity material, so the agent can pass the right `verify`
//! mode to designer's `seed_attach_upstream`:
//!   - "gpg"    -- detached `.sig` / `.asc`, no checksum sidecar
//!   - "sha256" -- sibling `.sha256`
//!   - "auto"   -- probe for whatever sidecar exists
//!   - "none"   -- no integrity material published at a stable URL

use serde::Serialize;

/// A single candidate upstream URL plus how it ships integrity
/// material. `note` records any assumption the template baked in
/// (e.g. "project path assumed == name") so the agent can sanity-check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub url: String,
    pub ecosystem: String,
    pub verify: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    Gnu,
    Apache,
    KernelOrg,
    Freedesktop,
    Gnome,
    Kde,
    PyPI,
    GithubRelease,
}

/// Every ecosystem, in the order [`suggest_urls`] emits them when no
/// ecosystem hint is given (most-deterministic first).
pub const ALL_ECOSYSTEMS: &[Ecosystem] = &[
    Ecosystem::Gnu,
    Ecosystem::KernelOrg,
    Ecosystem::Gnome,
    Ecosystem::Kde,
    Ecosystem::Freedesktop,
    Ecosystem::Apache,
    Ecosystem::PyPI,
    Ecosystem::GithubRelease,
];

impl Ecosystem {
    /// Parse a caller-supplied ecosystem token. Case-insensitive;
    /// accepts a few common aliases.
    pub fn from_token(s: &str) -> Option<Ecosystem> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gnu" => Some(Ecosystem::Gnu),
            "apache" => Some(Ecosystem::Apache),
            "kernel" | "kernel.org" | "kernelorg" | "linux" => Some(Ecosystem::KernelOrg),
            "freedesktop" | "freedesktop.org" | "fdo" => Some(Ecosystem::Freedesktop),
            "gnome" => Some(Ecosystem::Gnome),
            "kde" => Some(Ecosystem::Kde),
            "pypi" | "python" => Some(Ecosystem::PyPI),
            "github" | "github-release" | "github_release" | "gh" => Some(Ecosystem::GithubRelease),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Ecosystem::Gnu => "gnu",
            Ecosystem::Apache => "apache",
            Ecosystem::KernelOrg => "kernel.org",
            Ecosystem::Freedesktop => "freedesktop",
            Ecosystem::Gnome => "gnome",
            Ecosystem::Kde => "kde",
            Ecosystem::PyPI => "pypi",
            Ecosystem::GithubRelease => "github-release",
        }
    }
}

/// Expand candidates for `name`+`version`. When `ecosystem` is `Some`,
/// only that ecosystem's templates are emitted; when `None`, every
/// ecosystem that can be templated from `(name, version, repo)` alone
/// contributes (a menu the agent narrows with `probe_url`). `repo` is
/// `owner/name` and is only consumed by [`Ecosystem::GithubRelease`].
pub fn suggest_urls(
    name: &str,
    version: &str,
    ecosystem: Option<Ecosystem>,
    repo: Option<&str>,
) -> Vec<Candidate> {
    match ecosystem {
        Some(e) => candidates_for(e, name, version, repo),
        None => ALL_ECOSYSTEMS
            .iter()
            .flat_map(|e| candidates_for(*e, name, version, repo))
            .collect(),
    }
}

fn candidates_for(e: Ecosystem, name: &str, version: &str, repo: Option<&str>) -> Vec<Candidate> {
    match e {
        Ecosystem::Gnu => gnu(name, version),
        Ecosystem::KernelOrg => kernel_org(name, version),
        Ecosystem::Gnome => gnome(name, version),
        Ecosystem::Kde => kde(name, version),
        Ecosystem::Freedesktop => freedesktop(name, version),
        Ecosystem::Apache => apache(name, version),
        Ecosystem::PyPI => pypi(name, version),
        Ecosystem::GithubRelease => github_release(name, version, repo),
    }
}

fn gnu(name: &str, version: &str) -> Vec<Candidate> {
    // GNU mirrors ship a detached .sig and (almost) never a checksum
    // sidecar -- gpg is the real trust path. Both xz and gz are common.
    ["tar.xz", "tar.gz"]
        .iter()
        .map(|ext| {
            let url = format!("https://ftp.gnu.org/gnu/{name}/{name}-{version}.{ext}");
            Candidate {
                sig_url: Some(format!("{url}.sig")),
                url,
                ecosystem: "gnu".into(),
                verify: "gpg".into(),
                note: None,
            }
        })
        .collect()
}

fn kernel_org(name: &str, version: &str) -> Vec<Candidate> {
    // linux-<version>.tar.xz under v<major>.x; the .sign signs the
    // DECOMPRESSED tar, so the agent verifies after unxz.
    let Some(major) = version.split('.').next().filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let url = format!("https://cdn.kernel.org/pub/linux/kernel/v{major}.x/linux-{version}.tar.xz");
    let sig =
        format!("https://cdn.kernel.org/pub/linux/kernel/v{major}.x/linux-{version}.tar.sign");
    let note = if name == "linux" {
        None
    } else {
        Some(format!(
            "kernel.org artifact is always 'linux-<version>', not '{name}-<version>'"
        ))
    };
    vec![Candidate {
        url,
        ecosystem: "kernel.org".into(),
        verify: "gpg".into(),
        sig_url: Some(sig),
        note,
    }]
}

fn gnome(name: &str, version: &str) -> Vec<Candidate> {
    // download.gnome.org buckets by major.minor and ships a .sha256sum.
    let Some(series) = major_minor(version) else {
        return Vec::new();
    };
    let url = format!("https://download.gnome.org/sources/{name}/{series}/{name}-{version}.tar.xz");
    vec![Candidate {
        url,
        ecosystem: "gnome".into(),
        verify: "sha256".into(),
        sig_url: None,
        note: None,
    }]
}

fn kde(name: &str, version: &str) -> Vec<Candidate> {
    // KDE stable ships a detached .sig next to the tarball; the path
    // segment under stable/ varies per project, so name is a guess.
    let url = format!("https://download.kde.org/stable/{name}/{version}/{name}-{version}.tar.xz");
    vec![Candidate {
        sig_url: Some(format!("{url}.sig")),
        url,
        ecosystem: "kde".into(),
        verify: "gpg".into(),
        note: Some(
            "KDE 'stable/<project>' path assumed == name; verify the project segment".into(),
        ),
    }]
}

fn freedesktop(name: &str, version: &str) -> Vec<Candidate> {
    let url =
        format!("https://www.freedesktop.org/software/{name}/releases/{name}-{version}.tar.xz");
    vec![Candidate {
        url,
        ecosystem: "freedesktop".into(),
        verify: "auto".into(),
        sig_url: None,
        note: Some("freedesktop release path assumed == name".into()),
    }]
}

fn apache(name: &str, version: &str) -> Vec<Candidate> {
    // Apache dist ships .asc (PGP) and .sha512 next to each artifact.
    let url = format!("https://dlcdn.apache.org/{name}/{version}/{name}-{version}.tar.gz");
    vec![Candidate {
        sig_url: Some(format!("{url}.asc")),
        url,
        ecosystem: "apache".into(),
        verify: "gpg".into(),
        note: Some(
            "Apache project/artifact path assumed == name; check the project's KEYS file".into(),
        ),
    }]
}

fn pypi(name: &str, version: &str) -> Vec<Candidate> {
    // Legacy /packages/source/<first-letter>/<name>/ sdist path. Still
    // resolves for many projects; the agent should prefer the hashed
    // URL from the PyPI JSON API when this 404s.
    let Some(first) = name.chars().next() else {
        return Vec::new();
    };
    let first = first.to_ascii_lowercase();
    let url = format!(
        "https://files.pythonhosted.org/packages/source/{first}/{name}/{name}-{version}.tar.gz"
    );
    vec![Candidate {
        url,
        ecosystem: "pypi".into(),
        verify: "auto".into(),
        sig_url: None,
        note: Some(
            "legacy sdist path; prefer the hashed URL from the PyPI JSON API if this 404s".into(),
        ),
    }]
}

fn github_release(name: &str, version: &str, repo: Option<&str>) -> Vec<Candidate> {
    let Some(repo) = repo.filter(|r| r.contains('/')) else {
        // Without owner/repo there is nothing deterministic to emit.
        return Vec::new();
    };
    let mut out = Vec::new();
    // Preferred: a release asset the maintainer uploaded + signed.
    let asset =
        format!("https://github.com/{repo}/releases/download/{version}/{name}-{version}.tar.gz");
    out.push(Candidate {
        url: asset,
        ecosystem: "github-release".into(),
        verify: "auto".into(),
        sig_url: None,
        note: Some(
            "prefer a maintainer-uploaded release asset over the auto-generated archive".into(),
        ),
    });
    // Fallback: the auto-generated source archive (tag form + v-tag
    // form). NOT byte-reproducible -- GitHub may regenerate it.
    for tag in [version.to_string(), format!("v{version}")] {
        out.push(Candidate {
            url: format!("https://github.com/{repo}/archive/refs/tags/{tag}.tar.gz"),
            ecosystem: "github-release".into(),
            verify: "none".into(),
            sig_url: None,
            note: Some(
                "auto-generated archive: sha256 changes if GitHub regenerates it; not byte-reproducible"
                    .into(),
            ),
        });
    }
    out
}

/// First two dotted components of a version, joined (e.g. "2.80.1" ->
/// "2.80"). `None` if there aren't two leading components.
fn major_minor(version: &str) -> Option<String> {
    let mut it = version.split('.');
    let maj = it.next().filter(|s| !s.is_empty())?;
    let min = it.next().filter(|s| !s.is_empty())?;
    Some(format!("{maj}.{min}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnu_emits_xz_then_gz_with_sig_and_gpg() {
        let c = suggest_urls("tar", "1.35", Some(Ecosystem::Gnu), None);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].url, "https://ftp.gnu.org/gnu/tar/tar-1.35.tar.xz");
        assert_eq!(
            c[0].sig_url.as_deref(),
            Some("https://ftp.gnu.org/gnu/tar/tar-1.35.tar.xz.sig")
        );
        assert_eq!(c[0].verify, "gpg");
        assert_eq!(c[1].url, "https://ftp.gnu.org/gnu/tar/tar-1.35.tar.gz");
    }

    #[test]
    fn kernel_buckets_by_major_and_uses_linux_artifact_name() {
        let c = suggest_urls("linux", "6.9.1", Some(Ecosystem::KernelOrg), None);
        assert_eq!(c.len(), 1);
        assert_eq!(
            c[0].url,
            "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.9.1.tar.xz"
        );
        assert!(
            c[0].sig_url
                .as_deref()
                .unwrap()
                .ends_with("linux-6.9.1.tar.sign")
        );
        assert!(c[0].note.is_none());
    }

    #[test]
    fn kernel_notes_artifact_name_mismatch() {
        let c = suggest_urls("notlinux", "6.9", Some(Ecosystem::KernelOrg), None);
        assert!(c[0].note.as_deref().unwrap().contains("linux-<version>"));
    }

    #[test]
    fn kernel_empty_version_yields_nothing() {
        assert!(suggest_urls("linux", "", Some(Ecosystem::KernelOrg), None).is_empty());
    }

    #[test]
    fn gnome_derives_major_minor_series() {
        let c = suggest_urls("glib", "2.80.1", Some(Ecosystem::Gnome), None);
        assert_eq!(
            c[0].url,
            "https://download.gnome.org/sources/glib/2.80/glib-2.80.1.tar.xz"
        );
        assert_eq!(c[0].verify, "sha256");
    }

    #[test]
    fn gnome_single_component_version_yields_nothing() {
        assert!(suggest_urls("glib", "2", Some(Ecosystem::Gnome), None).is_empty());
    }

    #[test]
    fn pypi_uses_first_letter_bucket() {
        let c = suggest_urls("requests", "2.31.0", Some(Ecosystem::PyPI), None);
        assert_eq!(
            c[0].url,
            "https://files.pythonhosted.org/packages/source/r/requests/requests-2.31.0.tar.gz"
        );
    }

    #[test]
    fn github_needs_repo_else_empty() {
        assert!(suggest_urls("ripgrep", "14.1.0", Some(Ecosystem::GithubRelease), None).is_empty());
        let c = suggest_urls(
            "ripgrep",
            "14.1.0",
            Some(Ecosystem::GithubRelease),
            Some("BurntSushi/ripgrep"),
        );
        // asset + tag + v-tag
        assert_eq!(c.len(), 3);
        assert!(c[0].url.contains("/releases/download/14.1.0/"));
        assert!(c[1].url.ends_with("/archive/refs/tags/14.1.0.tar.gz"));
        assert!(c[2].url.ends_with("/archive/refs/tags/v14.1.0.tar.gz"));
        assert_eq!(c[1].verify, "none");
    }

    #[test]
    fn apache_and_kde_carry_assumption_notes() {
        let a = suggest_urls("httpd", "2.4.59", Some(Ecosystem::Apache), None);
        assert_eq!(a[0].verify, "gpg");
        assert!(a[0].sig_url.as_deref().unwrap().ends_with(".asc"));
        assert!(a[0].note.is_some());
        let k = suggest_urls("kcoreaddons", "6.3.0", Some(Ecosystem::Kde), None);
        assert!(k[0].note.is_some());
    }

    #[test]
    fn no_ecosystem_returns_a_menu_across_ecosystems() {
        let c = suggest_urls("foo", "1.2.3", None, None);
        // GNU (2) + kernel (1) + gnome (1) + kde (1) + fdo (1) +
        // apache (1) + pypi (1); github needs a repo so contributes 0.
        let ecos: std::collections::BTreeSet<_> = c.iter().map(|x| x.ecosystem.as_str()).collect();
        assert!(ecos.contains("gnu"));
        assert!(ecos.contains("gnome"));
        assert!(!ecos.contains("github-release"));
    }

    #[test]
    fn ecosystem_token_parsing_is_lenient() {
        assert_eq!(Ecosystem::from_token("GNU"), Some(Ecosystem::Gnu));
        assert_eq!(
            Ecosystem::from_token(" kernel.org "),
            Some(Ecosystem::KernelOrg)
        );
        assert_eq!(Ecosystem::from_token("gh"), Some(Ecosystem::GithubRelease));
        assert_eq!(Ecosystem::from_token("nope"), None);
    }

    #[test]
    fn ecosystem_as_str_round_trips_through_from_token() {
        for e in ALL_ECOSYSTEMS {
            assert_eq!(Ecosystem::from_token(e.as_str()), Some(*e));
        }
    }

    #[test]
    fn freedesktop_emits_a_release_candidate() {
        let c = suggest_urls("fontconfig", "2.15.0", Some(Ecosystem::Freedesktop), None);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].ecosystem, "freedesktop");
        assert!(c[0].url.contains("freedesktop.org/software/fontconfig/releases/"));
        assert!(c[0].url.ends_with("fontconfig-2.15.0.tar.xz"));
    }
}
