//! Directory-index backend: the generic fallback for upstreams that
//! neither GitHub releases nor Anitya cover (isl, and the long tail
//! that publishes tarballs on a plain listing page).
//!
//! Fetch the index page, regex its raw bytes for release filenames,
//! and pick the highest version. Unlike GitHub/Anitya -- which each
//! hand back "the latest" -- a listing exposes the whole history, so
//! this is the one backend that needs the numeric
//! [`Version`](crate::version::Version) comparator: lexically
//! `isl-0.9` outranks `isl-0.27`, numerically it does not.
//!
//! Matching the raw response (not parsed HTML) keeps it agnostic to
//! the listing's layout -- Apache autoindex, a hand-written project
//! page, an FTP-over-HTTP gateway all look the same to a filename
//! regex. The `version_regex` must carry one capture group around
//! the version; capture group 0 (the whole match) is taken as the
//! release filename for the reported artifact URL.

use regex::Regex;

use crate::error::Error;
use crate::fetcher::Fetcher;
use crate::version::{NewVersion, Version};

/// Archive suffixes a release filename may carry, most-preferred
/// first. Two jobs: deciding whether a backend-observed url is a
/// tarball at all (Anitya hands back the project homepage in the same
/// field), and enumerating the compressions a vanished filename may
/// have moved to.
pub(crate) const ARCHIVE_SUFFIXES: [&str; 8] = [
    ".tar.xz", ".tar.gz", ".tar.bz2", ".tar.zst", ".tgz", ".tar", ".zip", ".crate",
];

pub(crate) fn poll(
    index_url: &str,
    version_regex: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let all = candidates(index_url, version_regex, fetcher)?;
    let Some(latest) = Version::latest_of(all.iter().map(|v| v.raw.as_str())) else {
        return Ok(None);
    };
    Ok(all.iter().find(|v| v.raw == latest).cloned())
}

/// Every release on the index page with its artifact url, one per
/// version, in page order. The watch path filters these by track before
/// ranking, so an off-track newest cannot hide an on-track release.
pub(crate) fn candidates(
    index_url: &str,
    version_regex: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<NewVersion>, Error> {
    let re = compile(version_regex, index_url)?;
    let resp = fetcher.get(index_url)?;
    if resp.status == 404 {
        return Ok(Vec::new());
    }
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url: index_url.to_string(),
            status: resp.status,
        });
    }
    // The first filename per version wins, once the regex pins an extension.
    let mut out: Vec<NewVersion> = Vec::new();
    for c in re.captures_iter(&resp.body) {
        let (Some(v), Some(f)) = (c.get(1), c.get(0)) else {
            continue;
        };
        if !out.iter().any(|n| n.raw == v.as_str()) {
            out.push(NewVersion {
                raw: v.as_str().to_string(),
                artifact_url: join(index_url, f.as_str()),
            });
        }
    }
    Ok(out)
}

/// Every release version on the index page (the listing IS the
/// history -- free, unlike the other backends). Used lazily to
/// assess an already-planned bump.
pub(crate) fn history(
    index_url: &str,
    version_regex: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<String>, Error> {
    let re = compile(version_regex, index_url)?;
    let resp = fetcher.get(index_url)?;
    if resp.status == 404 {
        return Ok(Vec::new());
    }
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url: index_url.to_string(),
            status: resp.status,
        });
    }
    Ok(re
        .captures_iter(&resp.body)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect())
}

/// Re-resolve a release filename that is gone from its directory by
/// reading the directory's own HTML index.
///
/// A derived url substitutes the new version into the recipe's pinned
/// url, so it breaks the moment upstream changes compression
/// mid-series -- xdg-user-dirs shipped `.tar.gz` through 0.18 and only
/// `.tar.xz` from 0.19, and Anitya (which reports versions, not
/// artifacts) has no url to fall back to. The version is right and the
/// directory is right; only the extension moved, and the listing says
/// so. Returns the sibling's url, or `None` when the directory lists
/// no archive under this stem (no autoindex, a listing-less host, or a
/// release that genuinely is not there).
pub(crate) fn sibling_archive(
    artifact_url: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<String>, Error> {
    let Some((dir, filename)) = artifact_url.rsplit_once('/') else {
        return Ok(None);
    };
    // Anchor on the pinned suffix so `stem` is the release name minus
    // its compression; without one there is nothing to vary.
    let Some(pinned) = ARCHIVE_SUFFIXES.iter().find(|s| filename.ends_with(**s)) else {
        return Ok(None);
    };
    let stem = &filename[..filename.len() - pinned.len()];
    if stem.is_empty() {
        return Ok(None);
    }
    let index_url = format!("{dir}/");
    let resp = fetcher.get(&index_url)?;
    if !resp.is_success() {
        return Ok(None);
    }
    Ok(ARCHIVE_SUFFIXES
        .iter()
        .filter(|s| *s != pinned)
        .map(|s| format!("{stem}{s}"))
        .find(|candidate| mentions_file(&resp.body, candidate))
        .map(|candidate| join(dir, &candidate)))
}

/// Does `body` name exactly the file `candidate`, rather than merely
/// containing its name as a prefix or suffix of a longer one? Both
/// directions matter: `.tar` is a prefix of every `.tar.gz` row on the
/// page, and `p-1.2.tar.xz` sits inside `xp-1.2.tar.xz`. A filename
/// boundary is any character a filename cannot extend through -- the
/// quote, `>`, `/`, or whitespace an href or link text puts there.
fn mentions_file(body: &str, candidate: &str) -> bool {
    let extends = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~' | '+');
    body.match_indices(candidate).any(|(at, _)| {
        let before = body[..at].chars().next_back();
        let after = body[at + candidate.len()..].chars().next();
        !before.is_some_and(extends) && !after.is_some_and(extends)
    })
}

/// Compile `version_regex`, rejecting an uncompilable pattern or one
/// with no capture group as a configuration error.
pub(crate) fn compile(version_regex: &str, index_url: &str) -> Result<Regex, Error> {
    let re = Regex::new(version_regex).map_err(|e| Error::BadResponse {
        url: index_url.to_string(),
        message: format!("invalid version_regex {version_regex:?}: {e}"),
    })?;
    if re.captures_len() < 2 {
        return Err(Error::BadResponse {
            url: index_url.to_string(),
            message: format!(
                "version_regex {version_regex:?} needs a capture group around the version"
            ),
        });
    }
    Ok(re)
}

/// Derive a version_regex from a release filename and the version it
/// currently carries: `isl-0.27.tar.xz` + `0.27` ->
/// `isl\-([0-9]+(?:[._][0-9]+)*)\.tar\.xz`. The literal prefix and
/// suffix are regex-escaped and the version is replaced by a numeric
/// capture, so the operator usually writes no pattern at all. `None`
/// when the version does not appear in the filename (a derivation we
/// cannot trust -- fail loud rather than guess).
pub(crate) fn derive_pattern(filename: &str, version: &str) -> Option<String> {
    let at = filename.find(version)?;
    let prefix = &filename[..at];
    let suffix = &filename[at + version.len()..];
    Some(format!(
        "{}([0-9]+(?:[._][0-9]+)*){}",
        regex::escape(prefix),
        regex::escape(suffix)
    ))
}

/// Resolve a matched href against the index URL, the way a browser
/// would. Absolute is taken as-is; protocol-relative (`//host/path`)
/// borrows the index's scheme; root-relative (`/path`) hangs off the
/// index's origin -- which is how any listing that is a real web page
/// rather than an autoindex writes its links, GitHub's `/tags` among
/// them. Anything else is the index directory's child.
fn join(index_url: &str, filename: &str) -> String {
    if filename.starts_with("http://") || filename.starts_with("https://") {
        return filename.to_string();
    }
    if let Some(rest) = filename.strip_prefix("//") {
        let scheme = index_url.split_once("://").map_or("https", |(s, _)| s);
        return format!("{scheme}://{rest}");
    }
    if filename.starts_with('/') {
        if let Some(origin) = origin_of(index_url) {
            return format!("{origin}{filename}");
        }
    }
    format!("{}/{}", index_url.trim_end_matches('/'), filename)
}

/// `scheme://host[:port]` of an index url -- what a root-relative
/// href resolves against. `None` when there is no scheme to speak of.
fn origin_of(url: &str) -> Option<&str> {
    let after = url.split_once("://")?.1;
    let host_len = after.find('/').unwrap_or(after.len());
    Some(&url[..url.len() - after.len() + host_len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetcher::HttpResponse;
    use std::sync::Mutex;

    struct OneShot(Mutex<Option<HttpResponse>>);

    impl OneShot {
        fn new(status: u16, body: &str) -> Self {
            Self(Mutex::new(Some(HttpResponse {
                status,
                body: body.into(),
            })))
        }
    }

    impl Fetcher for OneShot {
        fn get(&self, _url: &str) -> Result<HttpResponse, Error> {
            Ok(self.0.lock().unwrap().take().expect("called twice"))
        }
    }

    // A slice of the real libisl.sourceforge.io listing: out of
    // order, mixed extensions, the 0.9-vs-0.27 lexical trap.
    const ISL_INDEX: &str = r#"<html><body>
      <a href="isl-0.09.tar.bz2">isl-0.09.tar.bz2</a>
      <a href="isl-0.10.tar.gz">isl-0.10.tar.gz</a>
      <a href="isl-0.26.tar.xz">isl-0.26.tar.xz</a>
      <a href="isl-0.27.tar.gz">isl-0.27.tar.gz</a>
      <a href="isl-0.27.tar.xz">isl-0.27.tar.xz</a>
      <a href="isl-0.27.tar.bz2">isl-0.27.tar.bz2</a>
    </body></html>"#;

    const ISL_RE: &str = r"isl-([0-9][0-9.]*[0-9])\.tar\.xz";

    #[test]
    fn picks_the_highest_version_pinned_to_the_xz_extension() {
        let f = OneShot::new(200, ISL_INDEX);
        let v = poll("https://libisl.sourceforge.io/", ISL_RE, &f)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "0.27");
        assert_eq!(v.artifact_url, "https://libisl.sourceforge.io/isl-0.27.tar.xz");
    }

    #[test]
    fn empty_listing_yields_no_version() {
        let f = OneShot::new(200, "<html>nothing here</html>");
        assert_eq!(poll("https://x/", ISL_RE, &f).unwrap(), None);
    }

    #[test]
    fn missing_index_is_no_version_not_an_error() {
        let f = OneShot::new(404, "");
        assert_eq!(poll("https://x/", ISL_RE, &f).unwrap(), None);
    }

    #[test]
    fn history_returns_every_matched_version_on_a_200() {
        // Kills the body stub and the `!resp.is_success()` delete-! (a
        // 200 must yield the versions, not an error / fixed vec).
        let f = OneShot::new(200, ISL_INDEX);
        let h = history("https://libisl.sourceforge.io/", ISL_RE, &f).unwrap();
        // Each .xz appears in both the href and the link text; history is
        // the raw (undeduped) match list for branch detection.
        assert_eq!(
            h,
            vec![
                "0.26".to_string(),
                "0.26".to_string(),
                "0.27".to_string(),
                "0.27".to_string()
            ]
        );
    }

    #[test]
    fn history_on_404_is_empty_not_error() {
        // `status == 404 -> !=` would fall through to the !is_success
        // error arm.
        let f = OneShot::new(404, "");
        assert_eq!(history("https://x/", ISL_RE, &f).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn server_error_surfaces() {
        let f = OneShot::new(503, "");
        let err = poll("https://x/", ISL_RE, &f).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 503, .. }), "{err:?}");
    }

    #[test]
    fn pre_release_tarballs_are_skipped_by_the_comparator() {
        // The regex matches isl-0.28rc1 too, but its version is not
        // purely numeric, so the comparator ignores it and 0.27 wins.
        let body = r#"<a href="isl-0.27.tar.xz">x</a> <a href="isl-0.28rc1.tar.xz">x</a>"#;
        let re = r"isl-([0-9][0-9.a-z]*)\.tar\.xz";
        let f = OneShot::new(200, body);
        assert_eq!(poll("https://x/", re, &f).unwrap().unwrap().raw, "0.27");
    }

    #[test]
    fn uncompilable_regex_is_a_config_error() {
        let err = compile("isl-([0-9", "https://x/").unwrap_err();
        assert!(matches!(err, Error::BadResponse { .. }), "{err:?}");
    }

    #[test]
    fn capture_less_regex_is_rejected() {
        let err = compile(r"isl-[0-9.]+\.tar\.xz", "https://x/").unwrap_err();
        match err {
            Error::BadResponse { message, .. } => assert!(message.contains("capture group"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn derive_pattern_from_filename_matches_the_listing() {
        let p = derive_pattern("isl-0.27.tar.xz", "0.27").unwrap();
        let f = OneShot::new(200, ISL_INDEX);
        // The derived regex drives a real poll to the right answer.
        assert_eq!(poll("https://x/", &p, &f).unwrap().unwrap().raw, "0.27");
    }

    #[test]
    fn derive_pattern_escapes_literals_and_captures_the_version() {
        let p = derive_pattern("isl-0.27.tar.xz", "0.27").unwrap();
        assert_eq!(p, r"isl\-([0-9]+(?:[._][0-9]+)*)\.tar\.xz");
        // Underscore-separated and prefixed filenames too.
        assert_eq!(
            derive_pattern("libnl-3.12.0.tar.gz", "3.12.0").unwrap(),
            r"libnl\-([0-9]+(?:[._][0-9]+)*)\.tar\.gz"
        );
    }

    #[test]
    fn derive_pattern_none_when_version_absent_from_filename() {
        assert_eq!(derive_pattern("isl-latest.tar.xz", "0.27"), None);
    }

    // The real user-dirs.freedesktop.org listing shape: .tar.gz through
    // 0.18, .tar.xz from 0.19, detached signature rows alongside.
    const XDG_INDEX: &str = r#"<html><body><table>
      <tr><td><a href="xdg-user-dirs-0.18.tar.gz">xdg-user-dirs-0.18.tar.gz</a></td></tr>
      <tr><td><a href="xdg-user-dirs-0.20.tar.xz">xdg-user-dirs-0.20.tar.xz</a></td></tr>
      <tr><td><a href="xdg-user-dirs-0.20.tar.xz.asc">xdg-user-dirs-0.20.tar.xz.asc</a></td></tr>
    </table></body></html>"#;

    const XDG_GZ: &str = "https://user-dirs.freedesktop.org/releases/xdg-user-dirs-0.20.tar.gz";

    /// Records every url asked for, always answering with one listing.
    struct Recording(u16, &'static str, Mutex<Vec<String>>);

    impl Recording {
        fn new(status: u16, body: &'static str) -> Self {
            Self(status, body, Mutex::new(Vec::new()))
        }
    }

    impl Fetcher for Recording {
        fn get(&self, url: &str) -> Result<HttpResponse, Error> {
            self.2.lock().unwrap().push(url.to_string());
            Ok(HttpResponse {
                status: self.0,
                body: self.1.into(),
            })
        }
    }

    #[test]
    fn sibling_archive_finds_the_moved_extension_in_the_release_directory() {
        let f = Recording::new(200, XDG_INDEX);
        assert_eq!(
            sibling_archive(XDG_GZ, &f).unwrap(),
            Some("https://user-dirs.freedesktop.org/releases/xdg-user-dirs-0.20.tar.xz".into())
        );
        // The directory, with the trailing slash an autoindex needs.
        assert_eq!(
            f.2.lock().unwrap().as_slice(),
            ["https://user-dirs.freedesktop.org/releases/".to_string()]
        );
    }

    #[test]
    fn sibling_archive_is_none_when_the_stem_is_absent_from_the_listing() {
        let f = OneShot::new(200, ISL_INDEX);
        assert_eq!(sibling_archive(XDG_GZ, &f).unwrap(), None);
    }

    /// A listing-less host (403 on the directory, a redirect to a
    /// landing page, a CDN that only serves files) is not an error --
    /// the caller still has its original 404 to report.
    #[test]
    fn sibling_archive_is_none_when_the_directory_is_not_browsable() {
        for status in [403, 404, 500] {
            let f = OneShot::new(status, "");
            assert_eq!(sibling_archive(XDG_GZ, &f).unwrap(), None, "status {status}");
        }
    }

    /// A url whose last segment carries no archive suffix has no stem
    /// to vary, so the listing is never even fetched.
    #[test]
    fn sibling_archive_needs_an_archive_suffix_and_a_stem() {
        let f = Recording::new(200, XDG_INDEX);
        assert_eq!(sibling_archive("https://x/releases/latest", &f).unwrap(), None);
        // Suffix-only filename: nothing left to match on.
        assert_eq!(sibling_archive("https://x/releases/.tar.gz", &f).unwrap(), None);
        // Not a url at all.
        assert_eq!(sibling_archive("no-slashes.tar.gz", &f).unwrap(), None);
        assert!(f.2.lock().unwrap().is_empty());
    }

    /// The pinned suffix is excluded from the search: a listing that
    /// still shows the 404-ing filename must not hand it straight back.
    #[test]
    fn sibling_archive_never_returns_the_url_that_just_failed() {
        let body = r#"<a href="xdg-user-dirs-0.20.tar.gz">xdg-user-dirs-0.20.tar.gz</a>"#;
        let f = OneShot::new(200, body);
        assert_eq!(sibling_archive(XDG_GZ, &f).unwrap(), None);
    }

    /// Suffix preference order decides when upstream publishes several.
    #[test]
    fn mentions_file_requires_both_filename_boundaries() {
        // `.tar` must not match through the `.gz` that follows it.
        assert!(!mentions_file(r#"<a href="p-1.2.tar.gz">x</a>"#, "p-1.2.tar"));
        assert!(mentions_file(r#"<a href="p-1.2.tar">x</a>"#, "p-1.2.tar"));
        // A longer stem must not be mistaken for this one.
        assert!(!mentions_file(r#"<a href="xp-1.2.tar.xz">x</a>"#, "p-1.2.tar.xz"));
        // A path-qualified href and a bare last line both count.
        assert!(mentions_file(r#"href="/rel/p-1.2.tar.xz""#, "p-1.2.tar.xz"));
        assert!(mentions_file("p-1.2.tar.xz", "p-1.2.tar.xz"));
        // The detached signature alone is not the tarball.
        assert!(!mentions_file("p-1.2.tar.xz.asc", "p-1.2.tar.xz"));
    }

    #[test]
    fn sibling_archive_prefers_xz_when_the_directory_offers_a_choice() {
        let body = r#"<a href="p-1.2.tar.bz2">a</a><a href="p-1.2.tar.xz">b</a>"#;
        let f = OneShot::new(200, body);
        assert_eq!(
            sibling_archive("https://h/rel/p-1.2.tar.gz", &f).unwrap(),
            Some("https://h/rel/p-1.2.tar.xz".into())
        );
    }

    /// The row that motivated this repair: xdg-user-dirs pins
    /// `.tar.gz` in Common and upstream ships only `.tar.xz` from 0.19.
    #[test]
    #[ignore = "network: reads user-dirs.freedesktop.org"]
    fn sibling_archive_live_repairs_xdg_user_dirs() {
        let found = sibling_archive(XDG_GZ, &crate::fetcher::UreqFetcher::new()).unwrap();
        assert_eq!(
            found,
            Some("https://user-dirs.freedesktop.org/releases/xdg-user-dirs-0.20.tar.xz".into())
        );
    }

    /// SPIRV-Tools ships two tag series on one repo -- its own
    /// `v2026.N` and the Vulkan SDK lockstep `vulkan-sdk-1.4.NNN.0`
    /// the recipe pins -- so the tags listing, filtered to one series,
    /// is the only backend that can see the right release. Live because
    /// the whole fix is about real page markup: GitHub writes these
    /// hrefs root-relative.
    #[test]
    #[ignore = "network: reads github.com/KhronosGroup/SPIRV-Tools/tags"]
    fn index_poll_live_filters_spirv_tools_to_the_vulkan_sdk_series() {
        const RE: &str =
            r"/KhronosGroup/SPIRV-Tools/archive/refs/tags/vulkan-sdk-([0-9][0-9.]*[0-9])\.tar\.gz";
        let v = poll(
            "https://github.com/KhronosGroup/SPIRV-Tools/tags",
            RE,
            &crate::fetcher::UreqFetcher::new(),
        )
        .unwrap()
        .expect("the tags page lists vulkan-sdk releases");
        assert!(v.raw.starts_with("1."), "picked the wrong series: {}", v.raw);
        const ARCHIVE: &str = "https://github.com/KhronosGroup/SPIRV-Tools/archive/refs/tags";
        assert_eq!(v.artifact_url, format!("{ARCHIVE}/vulkan-sdk-{}.tar.gz", v.raw));
    }

    #[test]
    fn absolute_matched_url_is_taken_as_is() {
        assert_eq!(join("https://x/", "https://cdn/y-1.tar.xz"), "https://cdn/y-1.tar.xz");
        assert_eq!(join("https://x/", "y-1.tar.xz"), "https://x/y-1.tar.xz");
        assert_eq!(join("https://x", "y-1.tar.xz"), "https://x/y-1.tar.xz");
    }

    /// GitHub's /tags page -- the listing for any project that ships two
    /// tag series and needs one of them filtered out -- writes its
    /// archive links root-relative. Appending one to the index url
    /// yields `.../tags//KhronosGroup/...`, which resolves nowhere.
    #[test]
    fn root_relative_href_resolves_against_the_index_origin() {
        const HREF: &str = "/KhronosGroup/SPIRV-Tools/archive/refs/tags/vulkan-sdk-1.4.357.0.tar.gz";
        assert_eq!(
            join("https://github.com/KhronosGroup/SPIRV-Tools/tags", HREF),
            format!("https://github.com{HREF}")
        );
        // A port rides along in the origin; a trailing slash on the
        // index changes nothing.
        assert_eq!(join("http://h:8080/a/b", "/c/d.tar.gz"), "http://h:8080/c/d.tar.gz");
        assert_eq!(join("https://h/a/", "/c.tar.gz"), "https://h/c.tar.gz");
        // Origin-only index url (no path) still resolves.
        assert_eq!(join("https://h", "/c.tar.gz"), "https://h/c.tar.gz");
    }

    #[test]
    fn protocol_relative_href_borrows_the_index_scheme() {
        assert_eq!(join("http://h/a", "//cdn/y.tar.gz"), "http://cdn/y.tar.gz");
        assert_eq!(join("https://h/a", "//cdn/y.tar.gz"), "https://cdn/y.tar.gz");
    }

    /// No scheme to resolve against: fall through to the child join
    /// rather than fabricate an origin.
    #[test]
    fn root_relative_href_without_a_scheme_falls_through() {
        assert_eq!(origin_of("not-a-url"), None);
        assert_eq!(join("not-a-url", "/c.tar.gz"), "not-a-url//c.tar.gz");
    }

    #[test]
    fn origin_of_stops_at_the_first_path_separator() {
        assert_eq!(origin_of("https://h/a/b"), Some("https://h"));
        assert_eq!(origin_of("https://h:8080/a"), Some("https://h:8080"));
        assert_eq!(origin_of("https://h"), Some("https://h"));
        assert_eq!(origin_of("https://h/"), Some("https://h"));
    }
}
