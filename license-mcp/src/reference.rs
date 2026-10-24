//! Seeding `<data-dir>/reference/`: the SPDX license-list-data plain texts
//! plus the checked-in `LicenseRef-*` bodies SPDX does not publish.
//!
//! license-api loads the directory at startup (tier-2 scan store and review
//! picker) and the worker pins texts out of it, so it has to exist on a
//! packaged node that has no source checkout to run `make license-corpus`
//! from.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Error;

/// A pinned license-list-data release: the texts extend every build's
/// tier-2 store, so they must not move under a node. Bump both by hand.
pub const SPDX_TARBALL_URL: &str =
    "https://github.com/spdx/license-list-data/archive/refs/tags/v3.29.0.tar.gz";
pub const SPDX_TARBALL_SHA256: &str = "d69195f5b11d4b84ffccd12d943e90732694d00fea42dc81fcc66f79d6cc8104";

/// v3.29.0 is 49 MB compressed; its 826 texts total 5 MB, the largest 46 KiB.
pub const MAX_TARBALL_BYTES: u64 = 128 << 20;
pub const MAX_TEXT_BYTES: u64 = 1 << 20;
pub const MAX_TEXTS_BYTES: u64 = 64 << 20;

/// Written after the SPDX texts, so a refreshed drop can never shadow one.
pub const CUSTOM_TEXTS: &[(&str, &str)] = &[(
    "LicenseRef-NPSL-0.95.txt",
    include_str!("../../autobuilder-license/licenses-custom/LicenseRef-NPSL-0.95.txt"),
)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seeded {
    pub spdx: usize,
    pub custom: usize,
}

/// True once an SPDX drop has landed; the custom texts alone do not count.
pub fn is_seeded(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        name.ends_with(".txt") && !name.starts_with("LicenseRef-") && !name.starts_with('.')
    })
}

pub fn seed(dir: &Path, url: &str, sha256: &str) -> Result<Seeded, Error> {
    let agent = system_tls::apply(ureq::AgentBuilder::new())
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(120))
        .user_agent(&version_stamp::stamp("license-api"))
        .build();
    let resp = agent.get(url).call().map_err(|e| Error::Fetch {
        url: url.to_string(),
        reason: e.to_string(),
    })?;
    let body = read_capped(resp.into_reader(), MAX_TARBALL_BYTES, url, "tarball")?;
    seed_from_bytes(&body, sha256, dir, url)
}

/// Nothing is unpacked unless `body` hashes to `sha256`.
pub fn seed_from_bytes(body: &[u8], sha256: &str, dir: &Path, url: &str) -> Result<Seeded, Error> {
    use sha2::Digest;
    let found: String = sha2::Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
    if !found.eq_ignore_ascii_case(sha256) {
        return Err(Error::ReferenceDigest {
            url: url.to_string(),
            expected: sha256.to_string(),
            found,
        });
    }
    seed_from_reader(body, dir, url)
}

/// Unpacks the tarball and the custom texts into a sibling staging dir and
/// swaps it in only once both are complete, so a stream cut short leaves
/// `dir` exactly as it was (and `is_seeded` false on a fresh node).
pub fn seed_from_reader<R: Read>(reader: R, dir: &Path, url: &str) -> Result<Seeded, Error> {
    let stage = sibling(dir, "seed")?;
    remove_tree(&stage)?;
    let staged = (|| {
        let spdx = seed_from_tarball(reader, &stage, url)?;
        let custom = write_custom(&stage)?;
        Ok(Seeded { spdx, custom })
    })();
    match staged {
        Ok(n) => swap_in(&stage, dir).map(|()| n),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage);
            Err(e)
        }
    }
}

/// Copies every `*/text/<id>.txt` of a license-list-data `.tar.gz` into
/// `dir`, by basename only.
pub fn seed_from_tarball<R: Read>(reader: R, dir: &Path, url: &str) -> Result<usize, Error> {
    create_dir(dir)?;
    let fetch_err = |e: std::io::Error| Error::Fetch {
        url: url.to_string(),
        reason: e.to_string(),
    };
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    let mut count = 0;
    let mut total = 0u64;
    for entry in archive.entries().map_err(fetch_err)? {
        let mut entry = entry.map_err(fetch_err)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let Some(name) = text_name(&entry.path().map_err(fetch_err)?) else {
            continue;
        };
        let body = read_capped(&mut entry, MAX_TEXT_BYTES, url, &name)?;
        total += body.len() as u64;
        if total > MAX_TEXTS_BYTES {
            return Err(too_large(url, "texts in total", MAX_TEXTS_BYTES));
        }
        write_atomic(&dir.join(&name), &body)?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::ReferenceTarballEmpty { url: url.to_string() });
    }
    Ok(count)
}

pub fn write_custom(dir: &Path) -> Result<usize, Error> {
    create_dir(dir)?;
    for (name, body) in CUSTOM_TEXTS {
        write_atomic(&dir.join(name), body.as_bytes())?;
    }
    Ok(CUSTOM_TEXTS.len())
}

/// At most `limit` bytes of `reader`; one more is an error, not a truncation.
fn read_capped(reader: impl Read, limit: u64, url: &str, what: &str) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    reader.take(limit + 1).read_to_end(&mut body).map_err(|e| Error::Fetch {
        url: url.to_string(),
        reason: e.to_string(),
    })?;
    if body.len() as u64 > limit {
        return Err(too_large(url, what, limit));
    }
    Ok(body)
}

fn too_large(url: &str, what: &str, limit: u64) -> Error {
    Error::ReferenceTooLarge {
        url: url.to_string(),
        what: what.to_string(),
        limit,
    }
}

fn text_name(path: &Path) -> Option<String> {
    let parent = path.parent()?.file_name()?;
    if parent != "text" {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let ok = name.ends_with(".txt")
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b));
    ok.then(|| name.to_string())
}

fn write_atomic(path: &Path, body: &[u8]) -> Result<(), Error> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp: PathBuf = path.with_file_name(format!(".{name}.tmp"));
    let io = |p: &Path| {
        let p = p.display().to_string();
        move |source| Error::Io { path: p, source }
    };
    std::fs::write(&tmp, body).map_err(io(&tmp))?;
    std::fs::rename(&tmp, path).map_err(io(path))
}

fn create_dir(dir: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dir).map_err(|source| Error::Io {
        path: dir.display().to_string(),
        source,
    })
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.display().to_string();
    move |source| Error::Io { path, source }
}

fn sibling(dir: &Path, tag: &str) -> Result<PathBuf, Error> {
    let name = dir.file_name().ok_or_else(|| Error::Io {
        path: dir.display().to_string(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "no directory name"),
    })?;
    Ok(dir.with_file_name(format!(".{}.{tag}-{}", name.to_string_lossy(), std::process::id())))
}

fn remove_tree(path: &Path) -> Result<(), Error> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_err(path)(e)),
        _ => Ok(()),
    }
}

/// The window between the two renames shows no dir at all, which reads as
/// unseeded (bundled fallback, `--if-empty` re-seeds), never as a partial set.
fn swap_in(stage: &Path, dir: &Path) -> Result<(), Error> {
    let old = sibling(dir, "old")?;
    remove_tree(&old)?;
    let had_old = dir.exists();
    if had_old {
        std::fs::rename(dir, &old).map_err(io_err(dir))?;
    }
    if let Err(e) = std::fs::rename(stage, dir) {
        if had_old {
            let _ = std::fs::rename(&old, dir);
        }
        let _ = std::fs::remove_dir_all(stage);
        return Err(io_err(dir)(e));
    }
    if had_old { remove_tree(&old) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tarball(files: &[(&str, &[u8])]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, body) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, path, *body).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn a_capped_read_takes_the_limit_and_refuses_one_byte_more() {
        assert_eq!(read_capped(&b"abcd"[..], 4, "u", "t").unwrap(), b"abcd");
        let e = read_capped(&b"abcde"[..], 4, "u", "t").unwrap_err();
        assert!(matches!(e, Error::ReferenceTooLarge { limit: 4, .. }), "{e:?}");
    }

    #[test]
    fn the_texts_together_may_fill_the_total_cap_and_no_more() {
        let tmp = tempfile::tempdir().unwrap();
        let text = vec![b'x'; MAX_TEXT_BYTES as usize];
        let names: Vec<String> = (0..=MAX_TEXTS_BYTES / MAX_TEXT_BYTES)
            .map(|i| format!("d/text/L{i}.txt"))
            .collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), text.as_slice())).collect();
        let (at_cap, over) = files.split_at(files.len() - 1);
        let n = seed_from_tarball(tarball(at_cap).as_slice(), &tmp.path().join("a"), "u").unwrap();
        assert_eq!(n as u64, MAX_TEXTS_BYTES / MAX_TEXT_BYTES);
        let mut all = at_cap.to_vec();
        all.push((over[0].0, b"y"));
        let e = seed_from_tarball(tarball(&all).as_slice(), &tmp.path().join("b"), "u").unwrap_err();
        assert!(matches!(e, Error::ReferenceTooLarge { .. }), "{e:?}");
    }

    #[test]
    fn a_tree_that_cannot_be_removed_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let held = tmp.path().join("held");
        std::fs::create_dir_all(held.join("in")).unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = remove_tree(&held);
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(r, Err(Error::Io { .. })), "{r:?}");
        remove_tree(&tmp.path().join("absent")).unwrap();
    }

    #[test]
    fn only_text_dir_txt_files_land_by_basename() {
        let tmp = tempfile::tempdir().unwrap();
        let tgz = tarball(&[
            ("license-list-data-main/text/MIT.txt", b"mit body"),
            ("license-list-data-main/text/GPL-2.0-only.txt", b"gpl body"),
            ("license-list-data-main/html/MIT.html", b"<html>"),
            ("license-list-data-main/json/text/x.json", b"{}"),
            ("license-list-data-main/text/deprecated/MIT.txt", b"nested"),
            ("license-list-data-main/README.md", b"readme"),
        ]);
        let n = seed_from_tarball(tgz.as_slice(), tmp.path(), "u").unwrap();
        assert_eq!(n, 2);
        assert_eq!(std::fs::read(tmp.path().join("MIT.txt")).unwrap(), b"mit body");
        let mut names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["GPL-2.0-only.txt", "MIT.txt"]);
    }

    #[test]
    fn a_tarball_without_texts_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let tgz = tarball(&[("license-list-data-main/README.md", b"readme")]);
        let err = seed_from_tarball(tgz.as_slice(), tmp.path(), "u").unwrap_err();
        assert!(matches!(err, Error::ReferenceTarballEmpty { .. }), "{err}");
    }

    #[test]
    fn a_non_gzip_body_is_a_fetch_error() {
        let tmp = tempfile::tempdir().unwrap();
        let err = seed_from_tarball(&b"<html>rate limited</html>"[..], tmp.path(), "u").unwrap_err();
        assert!(matches!(err, Error::Fetch { .. }), "{err}");
    }

    #[test]
    fn names_that_could_escape_or_hide_are_refused() {
        assert_eq!(text_name(Path::new("x/text/MIT.txt")).as_deref(), Some("MIT.txt"));
        assert_eq!(text_name(Path::new("x/text/.hidden.txt")), None);
        assert_eq!(text_name(Path::new("x/text/.txt")), None);
        assert_eq!(text_name(Path::new("x/text/a b.txt")), None);
        assert_eq!(text_name(Path::new("x/text/MIT.html")), None);
        assert_eq!(text_name(Path::new("text/MIT.txt")).as_deref(), Some("MIT.txt"));
        assert_eq!(text_name(Path::new("MIT.txt")), None);
    }

    #[test]
    fn custom_texts_overwrite_a_same_named_spdx_text() {
        let tmp = tempfile::tempdir().unwrap();
        let (name, body) = CUSTOM_TEXTS[0];
        std::fs::write(tmp.path().join(name), "stale").unwrap();
        assert_eq!(write_custom(tmp.path()).unwrap(), CUSTOM_TEXTS.len());
        assert_eq!(std::fs::read_to_string(tmp.path().join(name)).unwrap(), body);
    }

    #[test]
    fn custom_texts_match_the_checked_in_directory() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../autobuilder-license/licenses-custom");
        let mut on_disk: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with("LicenseRef-") && n.ends_with(".txt"))
            .collect();
        on_disk.sort();
        let mut embedded: Vec<_> = CUSTOM_TEXTS.iter().map(|(n, _)| n.to_string()).collect();
        embedded.sort();
        assert_eq!(embedded, on_disk, "add the new text to reference::CUSTOM_TEXTS");
        for (name, body) in CUSTOM_TEXTS {
            assert_eq!(std::fs::read_to_string(dir.join(name)).unwrap(), *body);
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn a_truncated_stream_leaves_a_fresh_dir_unseeded() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("reference");
        let big: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let tgz = tarball(&[("l/text/MIT.txt", b"mit"), ("l/text/Big.txt", &big)]);
        let err = seed_from_reader(&tgz[..tgz.len() / 2], &dir, "u").unwrap_err();
        assert!(matches!(err, Error::Fetch { .. }), "{err}");
        assert!(!dir.exists());
        assert!(!is_seeded(&dir));
        assert!(names(tmp.path()).is_empty(), "staging dir left behind");
    }

    #[test]
    fn a_truncated_stream_leaves_a_seeded_dir_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("reference");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("Old.txt"), "old").unwrap();
        let tgz = tarball(&[("l/text/MIT.txt", b"mit")]);
        assert!(seed_from_reader(&tgz[..10], &dir, "u").is_err());
        assert_eq!(names(&dir), ["Old.txt"]);
        assert_eq!(names(tmp.path()), ["reference"]);
    }

    #[test]
    fn a_full_stream_replaces_the_dir_with_every_text_plus_the_custom_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("reference");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("Gone.txt"), "dropped upstream").unwrap();
        let tgz = tarball(&[("l/text/MIT.txt", b"mit"), ("l/text/0BSD.txt", b"0bsd")]);
        let n = seed_from_reader(tgz.as_slice(), &dir, "u").unwrap();
        assert_eq!(n, Seeded { spdx: 2, custom: CUSTOM_TEXTS.len() });
        let mut want = vec!["0BSD.txt".to_string(), "MIT.txt".to_string()];
        want.extend(CUSTOM_TEXTS.iter().map(|(n, _)| n.to_string()));
        want.sort();
        assert_eq!(names(&dir), want);
        assert_eq!(names(tmp.path()), ["reference"]);
        assert!(is_seeded(&dir));
    }

    #[test]
    fn a_body_off_the_pinned_digest_is_refused_and_writes_nothing() {
        use sha2::Digest;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("reference");
        let tgz = tarball(&[("l/text/MIT.txt", b"mit")]);
        let err = seed_from_bytes(&tgz, SPDX_TARBALL_SHA256, &dir, "u").unwrap_err();
        assert!(matches!(err, Error::ReferenceDigest { .. }), "{err}");
        assert!(names(tmp.path()).is_empty());
        let good: String = sha2::Sha256::digest(&tgz).iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(seed_from_bytes(&tgz, &good, &dir, "u").unwrap().spdx, 1);
        assert!(is_seeded(&dir));
    }

    #[test]
    fn an_oversized_text_is_refused_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("reference");
        let big = vec![b'x'; 2 << 20];
        let tgz = tarball(&[("l/text/MIT.txt", b"mit"), ("l/text/X.txt", &big)]);
        let err = seed_from_reader(tgz.as_slice(), &dir, "u").unwrap_err();
        assert!(matches!(&err, Error::ReferenceTooLarge { what, .. } if what == "X.txt"), "{err}");
        assert!(names(tmp.path()).is_empty());
    }

    #[test]
    fn texts_past_the_total_cap_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let body = vec![b'x'; MAX_TEXT_BYTES as usize];
        let n = (MAX_TEXTS_BYTES / MAX_TEXT_BYTES) as usize + 1;
        let files: Vec<(String, &[u8])> = (0..n).map(|i| (format!("l/text/T{i}.txt"), &body[..])).collect();
        let files: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (p.as_str(), *b)).collect();
        let err = seed_from_reader(tarball(&files).as_slice(), &tmp.path().join("r"), "u").unwrap_err();
        assert!(matches!(&err, Error::ReferenceTooLarge { what, .. } if what == "texts in total"), "{err}");
        assert!(names(tmp.path()).is_empty());
    }

    #[test]
    fn the_pin_is_a_tag_and_a_well_formed_sha256() {
        assert!(SPDX_TARBALL_URL.contains("/refs/tags/v"), "{SPDX_TARBALL_URL}");
        assert_eq!(SPDX_TARBALL_SHA256.len(), 64);
        assert!(SPDX_TARBALL_SHA256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn only_an_spdx_text_marks_the_dir_seeded() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_seeded(&tmp.path().join("missing")));
        assert!(!is_seeded(tmp.path()));
        write_custom(tmp.path()).unwrap();
        std::fs::write(tmp.path().join(".MIT.txt.tmp"), "").unwrap();
        std::fs::write(tmp.path().join(".MIT.txt"), "").unwrap();
        assert!(!is_seeded(tmp.path()));
        std::fs::write(tmp.path().join("MIT.txt"), "").unwrap();
        assert!(is_seeded(tmp.path()));
    }
}
