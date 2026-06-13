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

pub(crate) fn poll(
    index_url: &str,
    version_regex: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let re = compile(version_regex, index_url)?;
    let resp = fetcher.get(index_url)?;
    if resp.status == 404 {
        return Ok(None);
    }
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url: index_url.to_string(),
            status: resp.status,
        });
    }

    // (version, whole-filename-match) for every release link on the
    // page; one filename per version once the regex pins an
    // extension.
    let candidates: Vec<(&str, &str)> = re
        .captures_iter(&resp.body)
        .filter_map(|c| Some((c.get(1)?.as_str(), c.get(0)?.as_str())))
        .collect();
    let Some(latest) = Version::latest_of(candidates.iter().map(|(v, _)| *v)) else {
        return Ok(None);
    };
    let filename = candidates
        .iter()
        .find(|(v, _)| *v == latest)
        .map(|(_, f)| *f)
        .expect("latest came from candidates");
    Ok(Some(NewVersion {
        raw: latest.to_string(),
        artifact_url: join(index_url, filename),
    }))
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

/// Resolve a matched filename against the index URL. An absolute
/// match (already a URL) is taken as-is; otherwise it is the index
/// directory's child.
fn join(index_url: &str, filename: &str) -> String {
    if filename.starts_with("http://") || filename.starts_with("https://") {
        return filename.to_string();
    }
    format!("{}/{}", index_url.trim_end_matches('/'), filename)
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

    #[test]
    fn absolute_matched_url_is_taken_as_is() {
        assert_eq!(join("https://x/", "https://cdn/y-1.tar.xz"), "https://cdn/y-1.tar.xz");
        assert_eq!(join("https://x/", "y-1.tar.xz"), "https://x/y-1.tar.xz");
        assert_eq!(join("https://x", "y-1.tar.xz"), "https://x/y-1.tar.xz");
    }
}
