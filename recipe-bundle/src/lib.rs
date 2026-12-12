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

use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// The top-level files a rebuild reads. Anything else in the directory
/// (`upstream-key.asc`, editor droppings, VCS metadata) is skipped, so the
/// bundle is exactly the recipe. `patches/` is walked recursively.
const TOP_LEVEL_FILES: &[&str] = &["recipe.toml", "overrides.lua"];
const PATCHES_DIR: &str = "patches";
const SPK_DIR: &str = "spk";

/// What a bundled entry is. `exec` and symlinks matter only for in-tree
/// source trees: `autobuilder_core::intree_content_digest` folds the exec
/// bit and the link target into a source's identity, so a bundle that
/// flattened either would round-trip to a recipe with a different source
/// digest than the one the build pinned.
enum Content {
    File { src: PathBuf, exec: bool },
    Symlink { target: PathBuf },
}

/// Build the deterministic bundle bytes for the recipe tree at `dir`.
///
/// Collects the known recipe files, everything under `patches/`, and every
/// in-tree `[[source]] path =` directory the recipe declares, sorts by
/// in-archive path, and writes each with a fully-zeroed header.
/// `recipe.toml` is required, or, for a Debian-shaped recipe (SPK-DIR.md), the
/// `spk/` directory: a tree with neither is not a recipe. An `spk/` recipe
/// bundles every file under `spk/` (control, changelog, copyright, sources,
/// rules, patches) plus `overrides.lua`, so the bundle address covers the whole
/// tree including the changelog.
pub fn create(dir: &Path) -> io::Result<Vec<u8>> {
    let recipe_toml = dir.join("recipe.toml");
    let spk = dir.join(SPK_DIR);
    let is_spk = !recipe_toml.is_file() && spk.is_dir();
    if !recipe_toml.is_file() && !is_spk {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}: no recipe.toml or spk/", dir.display()),
        ));
    }

    // (archive path, content), sorted by archive path.
    let mut entries: Vec<(String, Content)> = Vec::new();
    let top_level: &[&str] = if is_spk { &["overrides.lua"] } else { TOP_LEVEL_FILES };
    if is_spk {
        refuse_symlinked_root(&spk)?;
        collect_files(&spk, SPK_DIR, false, &mut entries)?;
    }
    for name in top_level {
        let p = dir.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => return Err(recipe_symlink(&p)),
            Ok(m) if m.is_file() => {
                entries.push(((*name).to_string(), Content::File { src: p, exec: false }));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let patches = dir.join(PATCHES_DIR);
    refuse_symlinked_root(&patches)?;
    if patches.is_dir() {
        collect_files(&patches, PATCHES_DIR, false, &mut entries)?;
    }
    for rel in intree_source_paths(dir, is_spk)? {
        let abs = dir.join(&rel);
        refuse_symlinked_root(&abs)?;
        if !abs.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}: in-tree source is not a directory", abs.display()),
            ));
        }
        collect_files(&abs, &rel, true, &mut entries)?;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    // A source `path` may name a tree already walked (`patches`, or two
    // sources nested in one another); the same file must appear once.
    entries.dedup_by(|a, b| a.0 == b.0);

    let mut builder = tar::Builder::new(Vec::new());
    builder.mode(tar::HeaderMode::Deterministic);
    for (arc_path, content) in &entries {
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        let bytes = match content {
            Content::File { src, exec } => {
                let bytes = std::fs::read(src)?;
                header.set_size(bytes.len() as u64);
                header.set_mode(if *exec { 0o755 } else { 0o644 });
                header.set_entry_type(tar::EntryType::Regular);
                bytes
            }
            Content::Symlink { target } => {
                header.set_size(0);
                header.set_mode(0o777);
                header.set_entry_type(tar::EntryType::Symlink);
                header
                    .set_link_name(target)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                Vec::new()
            }
        };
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

/// The `path =` of every in-tree `[[source]]` in `recipe_toml`, in
/// declaration order.
///
/// A deliberately minimal read rather than a call into
/// `autobuilder_core::parse_recipe`: this crate is a leaf that both the
/// dispatcher and `pkg-cli` depend on, and pulling the full recipe parser
/// in to learn four strings would invert that. The only field that decides
/// what goes in the tar is `path`, and its validation here matches
/// `build_sources`: safe-relative, and the target must be a directory.
fn intree_source_paths(dir: &Path, is_spk: bool) -> io::Result<Vec<String>> {
    let recipe_toml = dir.join(if is_spk { SPK_DIR } else { "recipe.toml" });
    let doc: toml::Value = if is_spk {
        toml::Value::Table(spk_dir::read(&recipe_toml).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", recipe_toml.display()))
        })?)
    } else {
        std::fs::read_to_string(&recipe_toml)?.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", recipe_toml.display()))
        })?
    };
    let Some(sources) = doc.get("source").and_then(|s| s.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in sources {
        let Some(path) = entry.get("path").and_then(|p| p.as_str()) else {
            continue;
        };
        // Normalized so `./source` and `source` cannot address the same
        // files under two different prefixes in one archive.
        let Some(norm) = safe_relative(Path::new(path)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: unsafe in-tree source path: {path}", recipe_toml.display()),
            ));
        };
        out.push(norm.to_string_lossy().replace('\\', "/"));
    }
    Ok(out)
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
        refuse_symlinked_ancestor(dest, &rel)?;
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if entry.header().entry_type().is_symlink() {
            let target = entry
                .link_name()?
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("bundle symlink has no target: {}", rel.display()),
                    )
                })?
                .into_owned();
            if !link_stays_inside(&rel, &target) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "bundle symlink escapes destination: {} -> {}",
                        rel.display(),
                        target.display()
                    ),
                ));
            }
            std::os::unix::fs::symlink(&target, &out)?;
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bundle entry is neither a file nor a symlink: {}", rel.display()),
            ));
        }
        io::copy(&mut entry, &mut std::fs::File::create_new(&out)?)?;
        // Only the exec bit is carried; create() writes exactly 0644 or
        // 0755, so this cannot widen a mode beyond what it bundled.
        if entry.header().mode()? & 0o111 != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

/// Writing through an earlier entry's symlink is how a chain of contained links escapes `dest`.
fn refuse_symlinked_ancestor(dest: &Path, rel: &Path) -> io::Result<()> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    let mut cur = dest.to_path_buf();
    for comp in parent.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bundle entry passes through a symlink: {}", rel.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether `target`, read from a symlink at `rel` inside the bundle,
/// resolves to a path still inside the bundle root. An absolute target, or
/// one whose `..` components climb past the root, does not. A `..` after a
/// normal component may pop a symlink the kernel would follow, so it is refused.
fn link_stays_inside(rel: &Path, target: &Path) -> bool {
    let mut stack: Vec<Component<'_>> = rel.parent().map(|p| p.components().collect()).unwrap_or_default();
    let mut descended = false;
    for comp in target.components() {
        match comp {
            Component::Normal(_) => {
                descended = true;
                stack.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if descended || stack.pop().is_none() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Recursively collect files under `dir` into `entries`, keyed by their
/// archive path (`<prefix>/<relative>`), forward-slashed.
///
/// `keep_metadata` preserves the exec bit and records symlinks as symlinks.
/// It is on for in-tree source trees, whose identity includes both, and off
/// for the recipe's own files, whose bundled mode has always been 0644 --
/// flipping that would move the address of every recipe in the corpus.
fn collect_files(
    dir: &Path,
    prefix: &str,
    keep_metadata: bool,
    entries: &mut Vec<(String, Content)>,
) -> io::Result<()> {
    let mut children: Vec<PathBuf> =
        std::fs::read_dir(dir)?.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>()?;
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: file name is not UTF-8", child.display()),
            ));
        };
        let arc = format!("{prefix}/{name}");
        let meta = std::fs::symlink_metadata(&child)?;
        if keep_metadata && meta.file_type().is_symlink() {
            entries.push((
                arc,
                Content::Symlink {
                    target: std::fs::read_link(&child)?,
                },
            ));
        } else if meta.file_type().is_symlink() {
            return Err(recipe_symlink(&child));
        } else if meta.is_dir() {
            collect_files(&child, &arc, keep_metadata, entries)?;
        } else if meta.is_file() {
            entries.push((
                arc,
                Content::File {
                    src: child.clone(),
                    exec: keep_metadata && is_executable(&child),
                },
            ));
        } else if keep_metadata {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a file, directory or symlink", child.display()),
            ));
        }
    }
    Ok(())
}

// Recipe files are bundled flat, so a followed link could loop or read outside the tree.
/// A symlinked `patches/` or source root would bundle whatever it points at.
fn refuse_symlinked_root(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(recipe_symlink(path)),
        _ => Ok(()),
    }
}

fn recipe_symlink(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{}: symlink in the recipe's own files", path.display()),
    )
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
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

    fn spk_sample(dir: &Path) {
        let doc: toml::Table = "[recipe]\nname = \"bash\"\nversion = \"5.3\"\nrelease = 13\nlicense_hint = \"GPL-3.0-or-later\"\n\n[[patch]]\nfile = \"0001-fix.patch\"\n"
            .parse()
            .unwrap();
        write(dir, "patches/0001-fix.patch", b"--- a\n+++ b\n");
        let opts = spk_dir::WriteOptions {
            maintainer: "Smech <smech@smech.xyz>".into(),
            timestamp: 951_782_400,
            distribution: "rolling".into(),
            changelog_message: "Initial.".into(),
        };
        spk_dir::write(&doc, dir, &dir.join("spk"), &opts).unwrap();
        // The patch lives inside spk/ now; the loose copy is not part of the recipe.
        std::fs::remove_dir_all(dir.join("patches")).unwrap();
        write(dir, "overrides.lua", b"-- hook\n");
    }

    #[test]
    fn an_spk_recipe_is_bundled_with_its_whole_spk_tree() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        spk_sample(a.path());
        spk_sample(b.path());
        assert_eq!(address(a.path()).unwrap(), address(b.path()).unwrap());

        let bytes = create(a.path()).unwrap();
        let dest = tempfile::tempdir().unwrap();
        unpack(&bytes, dest.path()).unwrap();
        for rel in ["spk/control", "spk/changelog", "spk/copyright", "spk/patches/series", "spk/patches/0001-fix.patch", "overrides.lua"] {
            assert_eq!(
                std::fs::read(a.path().join(rel)).unwrap(),
                std::fs::read(dest.path().join(rel)).unwrap(),
                "{rel}"
            );
        }
        assert!(!dest.path().join("recipe.toml").exists());
        assert_eq!(address(a.path()).unwrap(), address(dest.path()).unwrap());
    }

    #[test]
    fn a_changelog_edit_changes_the_address_of_an_spk_recipe() {
        let d = tempfile::tempdir().unwrap();
        spk_sample(d.path());
        let before = address(d.path()).unwrap();
        let log = d.path().join("spk/changelog");
        let mut text = std::fs::read_to_string(&log).unwrap();
        text.push_str("\n");
        std::fs::write(&log, text).unwrap();
        assert_ne!(address(d.path()).unwrap(), before);
    }

    #[test]
    fn requires_recipe_toml() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "overrides.lua", b"x");
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_directory_where_a_top_level_file_goes_is_not_bundled() {
        let plain = tempfile::tempdir().unwrap();
        let with_dir = tempfile::tempdir().unwrap();
        for d in [plain.path(), with_dir.path()] {
            write(d, "recipe.toml", b"[recipe]\nname = \"x\"\n");
        }
        write(with_dir.path(), "overrides.lua/inner", b"x");
        assert_eq!(address(with_dir.path()).unwrap(), address(plain.path()).unwrap());
    }

    #[test]
    fn an_ancestor_that_is_a_file_is_an_error_not_a_pass() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a", b"x");
        let e = refuse_symlinked_ancestor(d.path(), Path::new("a/b/c")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotADirectory);
        refuse_symlinked_ancestor(d.path(), Path::new("new/b/c")).unwrap();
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
    fn retired_sidecars_and_the_upstream_key_are_not_bundled() {
        let a = tempfile::tempdir().unwrap();
        sample(a.path());
        let base = address(a.path()).unwrap();
        write(a.path(), "sources.toml", b"[[source]]\n");
        write(a.path(), "overrides.toml", b"[recipe]\n");
        write(a.path(), "upstream-key.asc", b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n");
        assert_eq!(address(a.path()).unwrap(), base);
    }

    fn with_intree(dir: &Path, body: &str) {
        write(
            dir,
            "recipe.toml",
            b"[recipe]\nname = \"filesystem\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\npath = \"source\"\n",
        );
        write(dir, "source/Makefile", body.as_bytes());
    }

    // The blocker: the bundle is the recipe's content address, so two trees
    // differing only inside an in-tree source must not collide.
    #[test]
    fn intree_source_content_changes_the_address() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        with_intree(a.path(), "install:\n\t@echo one\n");
        with_intree(b.path(), "install:\n\t@echo two\n");
        assert_ne!(address(a.path()).unwrap(), address(b.path()).unwrap());
    }

    #[test]
    fn intree_source_round_trips_and_re_bundles_to_the_same_address() {
        let src = tempfile::tempdir().unwrap();
        with_intree(src.path(), "install:\n\t@true\n");
        write(src.path(), "source/nested/data.conf", b"k=v\n");
        let bytes = create(src.path()).unwrap();

        let dest = tempfile::tempdir().unwrap();
        unpack(&bytes, dest.path()).unwrap();
        assert_eq!(
            std::fs::read(dest.path().join("source/nested/data.conf")).unwrap(),
            b"k=v\n"
        );
        assert_eq!(create(src.path()).unwrap(), create(dest.path()).unwrap());
    }

    // autobuilder_core::intree_content_digest folds the exec bit into a
    // source's identity, so losing it would re-digest differently on rebuild.
    #[test]
    fn intree_exec_bit_survives_the_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let src = tempfile::tempdir().unwrap();
        with_intree(src.path(), "install:\n\t@true\n");
        let script = src.path().join("source/gen.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dest = tempfile::tempdir().unwrap();
        unpack(&create(src.path()).unwrap(), dest.path()).unwrap();
        let mode = std::fs::metadata(dest.path().join("source/gen.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "exec bit lost: {mode:o}");
        assert_eq!(create(src.path()).unwrap(), create(dest.path()).unwrap());
    }

    #[test]
    fn a_plain_intree_file_does_not_come_back_executable() {
        use std::os::unix::fs::PermissionsExt;
        let src = tempfile::tempdir().unwrap();
        with_intree(src.path(), "install:\n\t@true\n");
        let dest = tempfile::tempdir().unwrap();
        unpack(&create(src.path()).unwrap(), dest.path()).unwrap();
        let mode = std::fs::metadata(dest.path().join("source/Makefile"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0, "exec bit invented: {mode:o}");
    }

    // Symlinks are part of the digest too, and must not be flattened into
    // a copy of their target.
    #[test]
    fn intree_symlink_survives_as_a_symlink() {
        let src = tempfile::tempdir().unwrap();
        with_intree(src.path(), "install:\n\t@true\n");
        std::os::unix::fs::symlink("Makefile", src.path().join("source/GNUmakefile")).unwrap();

        let dest = tempfile::tempdir().unwrap();
        unpack(&create(src.path()).unwrap(), dest.path()).unwrap();
        let link = dest.path().join("source/GNUmakefile");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("Makefile"));
        assert_eq!(create(src.path()).unwrap(), create(dest.path()).unwrap());
    }

    #[test]
    fn a_missing_intree_source_is_an_error_not_a_silent_skip() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "recipe.toml",
            b"[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\npath = \"source\"\n",
        );
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_escaping_intree_source_path_is_rejected() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "recipe.toml",
            b"[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\npath = \"../elsewhere\"\n",
        );
        assert_eq!(
            create(d.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_remote_source_contributes_no_entries() {
        let d = tempfile::tempdir().unwrap();
        let body = "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n";
        write(d.path(), "recipe.toml", body.as_bytes());
        let bare = address(d.path()).unwrap();

        let e = tempfile::tempdir().unwrap();
        write(
            e.path(),
            "recipe.toml",
            body.as_bytes(),
        );
        // Same recipe.toml bytes plus an unrelated directory: nothing to add.
        write(e.path(), "source/stray.txt", b"not declared\n");
        assert_eq!(address(e.path()).unwrap(), bare);
    }

    #[test]
    fn a_symlink_among_the_recipe_files_is_an_error() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret", b"s");
        let secret = outside.path().join("secret");
        let cases: [&dyn Fn(&Path); 3] = [
            &|d| std::os::unix::fs::symlink(".", d.join("patches/loop")).unwrap(),
            &|d| std::os::unix::fs::symlink(&secret, d.join("patches/x.patch")).unwrap(),
            &|d| {
                std::fs::rename(d.join("recipe.toml"), d.join("real.toml")).unwrap();
                std::os::unix::fs::symlink("real.toml", d.join("recipe.toml")).unwrap();
            },
        ];
        for add in cases {
            let d = tempfile::tempdir().unwrap();
            sample(d.path());
            add(d.path());
            assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn a_symlinked_patches_dir_or_source_root_is_an_error() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret", b"s");
        let d = tempfile::tempdir().unwrap();
        with_intree(d.path(), "all:\n");
        std::fs::remove_dir_all(d.path().join("source")).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("source")).unwrap();
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        let d = tempfile::tempdir().unwrap();
        sample(d.path());
        std::fs::remove_dir_all(d.path().join("patches")).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("patches")).unwrap();
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_non_utf8_name_is_an_error_not_a_silent_skip() {
        use std::os::unix::ffi::OsStrExt;
        for dir in ["source", "patches"] {
            let d = tempfile::tempdir().unwrap();
            with_intree(d.path(), "all:\n");
            std::fs::create_dir_all(d.path().join(dir)).unwrap();
            let name = std::ffi::OsStr::from_bytes(b"bad\xff");
            std::fs::write(d.path().join(dir).join(name), b"x").unwrap();
            assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::InvalidData, "{dir}");
        }
    }

    #[test]
    fn a_fifo_in_an_intree_source_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        with_intree(d.path(), "all:\n");
        let fifo = d.path().join("source/pipe");
        let st = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(st.success());
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn overlapping_source_paths_bundle_each_file_once() {
        let d = tempfile::tempdir().unwrap();
        sample(d.path());
        write(
            d.path(),
            "recipe.toml",
            b"[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\npath = \"patches\"\n\n[[source]]\npath = \"source\"\n\n[[source]]\npath = \"./source/sub\"\n",
        );
        write(d.path(), "source/top", b"t");
        write(d.path(), "source/sub/leaf", b"l");
        let bytes = create(d.path()).unwrap();
        let mut archive = tar::Archive::new(&bytes[..]);
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "overrides.lua",
                "patches/0001-fix.patch",
                "patches/nested/0002.patch",
                "recipe.toml",
                "source/sub/leaf",
                "source/top",
            ]
        );
    }

    #[test]
    fn an_intree_source_naming_a_file_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        with_intree(d.path(), "all:\n");
        std::fs::remove_dir_all(d.path().join("source")).unwrap();
        write(d.path(), "source", b"not a dir");
        assert_eq!(create(d.path()).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn unparseable_recipe_toml_fails_loudly() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "recipe.toml", b"[recipe\nname =\n");
        assert_eq!(
            create(d.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    enum E<'a> {
        File(&'a str, &'a [u8]),
        Link(&'a str, &'a str),
        Dir(&'a str),
        Hard(&'a str, &'a str),
    }

    // Raw header bytes, so no tar-crate path validation stands between a
    // hostile entry and unpack().
    fn raw_tar(entries: &[E<'_>]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for e in entries {
            let mut h = tar::Header::new_gnu();
            let (name, data, ty, link): (&str, &[u8], _, &str) = match e {
                E::File(n, d) => (n, d, tar::EntryType::Regular, ""),
                E::Link(n, t) => (n, b"", tar::EntryType::Symlink, t),
                E::Dir(n) => (n, b"", tar::EntryType::Directory, ""),
                E::Hard(n, t) => (n, b"", tar::EntryType::Link, t),
            };
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            h.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(ty);
            h.set_cksum();
            b.append(&h, data).unwrap();
        }
        b.into_inner().unwrap()
    }

    // Unpacks into <root>/dest and returns the result plus every name that
    // appeared in <root> besides dest.
    fn unpack_hostile(entries: &[E<'_>]) -> (io::Result<()>, Vec<String>) {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("dest");
        let r = unpack(&raw_tar(entries), &dest);
        let mut stray: Vec<String> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "dest")
            .collect();
        stray.sort();
        (r, stray)
    }

    #[test]
    fn a_symlink_chain_cannot_write_outside_dest() {
        let chains: [&[E<'_>]; 3] = [
            &[E::Link("a/up", ".."), E::Link("b", "a/up/.."), E::File("b/evil", b"x")],
            &[E::Link("l1", "."), E::Link("l2", "l1/.."), E::File("l2/evil", b"x")],
            &[E::Link("d1", "."), E::Link("d1/d2", ".."), E::File("d1/d2/pwned", b"x")],
        ];
        for chain in chains {
            let (r, stray) = unpack_hostile(chain);
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(stray.is_empty(), "wrote outside dest: {stray:?}");
        }
    }

    #[test]
    fn unpack_rejects_hostile_entries() {
        let hostile: [&[E<'_>]; 6] = [
            &[E::File("../x", b"x")],
            &[E::File("a/../../x", b"x")],
            &[E::File("/etc/x", b"x")],
            &[E::Link("l", "/etc")],
            &[E::Link("l", "../..")],
            &[E::Link("l", "")],
        ];
        for entries in hostile {
            let (r, stray) = unpack_hostile(entries);
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(stray.is_empty(), "wrote outside dest: {stray:?}");
        }
    }

    #[test]
    fn unpack_rejects_entry_types_create_never_emits() {
        for entries in [
            &[E::Dir("patches")][..],
            &[E::File("recipe.toml", b"x"), E::Hard("h", "recipe.toml")][..],
        ] {
            let (r, stray) = unpack_hostile(entries);
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(stray.is_empty());
        }
    }

    #[test]
    fn an_entry_under_an_earlier_symlink_is_refused() {
        let (r, stray) = unpack_hostile(&[E::Link("s", "."), E::File("s/x", b"x")]);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(stray.is_empty());
    }

    #[test]
    fn a_duplicate_entry_does_not_write_through_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("dest");
        let bytes = raw_tar(&[
            E::File("recipe.toml", b"orig"),
            E::Link("x", "recipe.toml"),
            E::File("x", b"overwrite"),
        ]);
        assert_eq!(unpack(&bytes, &dest).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(dest.join("recipe.toml")).unwrap(), b"orig");
    }

    // Changing this hex moves every recipe_bundle_sha256 already pinned in
    // published provenance records; only a deliberate re-pin may do that.
    #[test]
    fn golden_address_pins_the_bundle_format() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        sample(d.path());
        write(
            d.path(),
            "recipe.toml",
            b"[recipe]\nname = \"g\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\npath = \"source\"\n",
        );
        write(d.path(), "source/Makefile", b"all:\n");
        let script = d.path().join("source/gen.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("Makefile", d.path().join("source/GNUmakefile")).unwrap();
        assert_eq!(address(d.path()).unwrap(), "6651fe4a72a512c4c832911e22860bdc5c26314af0679bf44a5079202b9abc32");
    }

    #[test]
    fn link_stays_inside_rejects_escapes() {
        assert!(link_stays_inside(Path::new("source/link"), Path::new("Makefile")));
        assert!(link_stays_inside(Path::new("source/a/link"), Path::new("../Makefile")));
        assert!(!link_stays_inside(Path::new("source/link"), Path::new("../../etc/passwd")));
        assert!(!link_stays_inside(Path::new("source/link"), Path::new("/etc/passwd")));
        assert!(!link_stays_inside(Path::new("source/a/link"), Path::new("b/../x")));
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
