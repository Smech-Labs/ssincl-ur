//! The recipe bundle: a deterministic tar of a recipe tree, addressed by the
//! sha256 of its bytes.
//!
//! A schema-5 provenance record pins the recipe a build ran by
//! `recipe_bundle_sha256` -- the content address of this bundle -- so a rebuild
//! reconstructs the recipe from the record alone, no tree handed to it. See
//! `docs/design/buildroot-attestation.md` "Recipe bundle".
//!
//! Determinism is the whole point: the same recipe tree must hash to the same
//! bundle sha, on any host, so a reproduced build re-bundling its own recipe
//! lands the same address. The tar is therefore fully normalized -- entries
//! sorted by path, mtime/uid/gid zeroed, mode canonicalized, owner names
//! empty -- so nothing host- or time-dependent leaks into the bytes. Plain
//! tar, no gzip: gzip stamps an mtime and OS byte that would break it.

use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// Files a recipe tree can hold. Only these are bundled; anything else in the
/// directory (editor droppings, VCS metadata, build scratch) is skipped so the
/// bundle is exactly the recipe and nothing incidental. `patches/` is walked
/// recursively; the rest are top-level files.
const TOP_LEVEL_FILES: &[&str] = &[
    "recipe.toml",
    "sources.toml",
    "overrides.toml",
    "overrides.lua",
];
const PATCHES_DIR: &str = "patches";

/// Build the deterministic bundle bytes for the recipe tree at `dir`.
///
/// Collects the known recipe files (and everything under `patches/`), sorts by
/// in-archive path, and writes each with a fully-zeroed header. `recipe.toml`
/// is required; a tree without it is not a recipe.
pub fn create(dir: &Path) -> io::Result<Vec<u8>> {
    let recipe_toml = dir.join("recipe.toml");
    if !recipe_toml.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}: no recipe.toml", dir.display()),
        ));
    }

    // (archive path, absolute source path), sorted by archive path.
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for name in TOP_LEVEL_FILES {
        let p = dir.join(name);
        if p.is_file() {
            entries.push(((*name).to_string(), p));
        }
    }
    let patches = dir.join(PATCHES_DIR);
    if patches.is_dir() {
        collect_files(&patches, PATCHES_DIR, &mut entries)?;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut builder = tar::Builder::new(Vec::new());
    builder.mode(tar::HeaderMode::Deterministic);
    for (arc_path, src) in &entries {
        let bytes = std::fs::read(src)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header
            .set_path(arc_path)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        header.set_cksum();
        builder.append(&header, &bytes[..])?;
    }
    builder.into_inner().and_then(|mut w| {
        w.flush()?;
        Ok(w)
    })
}

/// The content address of the bundle at `dir` -- `sha256(create(dir))`.
pub fn address(dir: &Path) -> io::Result<String> {
    Ok(sha256_hex(&create(dir)?))
}

/// Unpack `bytes` (a bundle produced by [`create`]) into `dest`, which is
/// created if absent. Rejects any entry whose path escapes `dest` (absolute or
/// `..`), so a malicious bundle cannot write outside the target. The result is
/// a directory `UpstreamTree::load` reads exactly like an on-disk recipe.
pub fn unpack(bytes: &[u8], dest: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(bytes);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let rel = safe_relative(&path).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bundle entry escapes destination: {}", path.display()),
            )
        })?;
        let out = dest.join(&rel);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        std::fs::write(&out, &buf)?;
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Recursively collect files under `dir` into `entries`, keyed by their
/// archive path (`<prefix>/<relative>`), forward-slashed.
fn collect_files(dir: &Path, prefix: &str, entries: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    let mut children: Vec<PathBuf> =
        std::fs::read_dir(dir)?.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>()?;
    children.sort();
    for child in children {
        let name = child.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        let arc = format!("{prefix}/{name}");
        if child.is_dir() {
            collect_files(&child, &arc, entries)?;
        } else if child.is_file() {
            entries.push((arc, child));
        }
    }
    Ok(())
}

/// A tar entry path is safe iff it is relative and contains no `..` or root
/// components -- otherwise unpacking could write outside the destination.
fn safe_relative(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, content: &[u8]) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    fn sample(dir: &Path) {
        write(dir, "recipe.toml", b"[recipe]\nname = \"bash\"\nversion = \"5.3\"\nrelease = 13\n");
        write(dir, "overrides.lua", b"-- hook\n");
        write(dir, "patches/0001-fix.patch", b"--- a\n+++ b\n");
        write(dir, "patches/nested/0002.patch", b"deeper\n");
    }

    #[test]
    fn same_tree_hashes_identically() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        sample(a.path());
        sample(b.path());
        assert_eq!(address(a.path()).unwrap(), address(b.path()).unwrap());
    }

    #[test]
    fn create_is_byte_stable_across_calls() {
        let d = tempfile::tempdir().unwrap();
        sample(d.path());
        assert_eq!(create(d.path()).unwrap(), create(d.path()).unwrap());
    }

    #[test]
    fn round_trips_through_unpack() {
        let src = tempfile::tempdir().unwrap();
        sample(src.path());
        let bytes = create(src.path()).unwrap();

        let dest = tempfile::tempdir().unwrap();
        unpack(&bytes, dest.path()).unwrap();

        for rel in ["recipe.toml", "overrides.lua", "patches/0001-fix.patch", "patches/nested/0002.patch"] {
            assert_eq!(
                std::fs::read(src.path().join(rel)).unwrap(),
                std::fs::read(dest.path().join(rel)).unwrap(),
                "{rel}"
            );
        }
        // Re-bundling the unpacked tree reproduces the same address.
        assert_eq!(create(src.path()).unwrap(), create(dest.path()).unwrap());
    }

    #[test]
    fn requires_recipe_toml() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "overrides.lua", b"x");
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn incidental_files_are_not_bundled() {
        let a = tempfile::tempdir().unwrap();
        sample(a.path());
        let base = address(a.path()).unwrap();
        // A stray editor file and a VCS dir must not change the address.
        write(a.path(), "recipe.toml.swp", b"junk");
        write(a.path(), ".git/config", b"[core]");
        assert_eq!(address(a.path()).unwrap(), base);
    }

    #[test]
    fn safe_relative_rejects_escapes_and_normalizes() {
        // Defense in depth: the guard unpack() applies to every entry path.
        // (The tar crate itself refuses to write a `..` entry, so a malicious
        // bundle can only arrive hand-forged; this pins the guard regardless.)
        assert!(safe_relative(Path::new("../escape")).is_none());
        assert!(safe_relative(Path::new("a/../../escape")).is_none());
        assert!(safe_relative(Path::new("/etc/passwd")).is_none());
        assert!(safe_relative(Path::new("")).is_none());
        assert_eq!(
            safe_relative(Path::new("./patches/0001.patch")).unwrap(),
            PathBuf::from("patches/0001.patch")
        );
    }
}
