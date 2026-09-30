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

/// Always the moving head: SPDX changes rarely enough that tracking a
/// release pin is not worth the upkeep.
pub const SPDX_TARBALL_URL: &str =
    "https://github.com/spdx/license-list-data/archive/refs/heads/main.tar.gz";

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

pub fn seed(dir: &Path, url: &str) -> Result<Seeded, Error> {
    create_dir(dir)?;
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(120))
        .user_agent(&version_stamp::stamp("license-api"))
        .build();
    let resp = agent.get(url).call().map_err(|e| Error::Fetch {
        url: url.to_string(),
        reason: e.to_string(),
    })?;
    let spdx = seed_from_tarball(resp.into_reader(), dir, url)?;
    let custom = write_custom(dir)?;
    Ok(Seeded { spdx, custom })
}

/// Copies every `*/text/<id>.txt` of a license-list-data `.tar.gz` into
/// `dir`, by basename only. Each file lands by rename so a live reader
/// never sees a torn text.
pub fn seed_from_tarball<R: Read>(reader: R, dir: &Path, url: &str) -> Result<usize, Error> {
    create_dir(dir)?;
    let fetch_err = |e: std::io::Error| Error::Fetch {
        url: url.to_string(),
        reason: e.to_string(),
    };
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    let mut count = 0;
    for entry in archive.entries().map_err(fetch_err)? {
        let mut entry = entry.map_err(fetch_err)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let Some(name) = text_name(&entry.path().map_err(fetch_err)?) else {
            continue;
        };
        let mut body = Vec::new();
        entry.read_to_end(&mut body).map_err(fetch_err)?;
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

fn text_name(path: &Path) -> Option<String> {
    let parent = path.parent()?.file_name()?;
    if parent != "text" {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let ok = name.len() > ".txt".len()
        && name.ends_with(".txt")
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
