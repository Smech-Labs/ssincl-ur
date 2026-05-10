use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pkg_format::{FileEntry, Manifest};
use sha2::{Digest, Sha256};
use tar::EntryType;

use crate::Error;
use crate::outer::OuterHasher;
use crate::path::{build_dest_path, manifest_to_relative, normalize_tar_path, tmp_sibling};

pub struct PayloadReader<'m, R: Read> {
    reader: Option<R>,
    manifest: &'m Manifest,
}

pub fn open<'m, R: Read>(reader: R, manifest: &'m Manifest) -> PayloadReader<'m, R> {
    PayloadReader { reader: Some(reader), manifest }
}

impl<'m, R: Read> PayloadReader<'m, R> {
    pub fn extract_to(&mut self, dest: &Path) -> Result<(), Error> {
        let reader = self.reader.take().ok_or_else(|| {
            Error::Io(std::io::Error::other("PayloadReader already consumed"))
        })?;
        std::fs::create_dir_all(dest)?;
        process(reader, self.manifest, Some(dest))
    }

    pub fn verify_only(&mut self) -> Result<(), Error> {
        let reader = self.reader.take().ok_or_else(|| {
            Error::Io(std::io::Error::other("PayloadReader already consumed"))
        })?;
        process(reader, self.manifest, None)
    }
}

struct StagedRename {
    tmp: PathBuf,
    final_path: PathBuf,
}

#[derive(Default)]
struct CleanupGuard {
    staged: Vec<StagedRename>,
    armed: bool,
}

impl CleanupGuard {
    fn arm() -> Self { Self { staged: Vec::new(), armed: true } }
    fn stage(&mut self, tmp: PathBuf, final_path: PathBuf) {
        self.staged.push(StagedRename { tmp, final_path });
    }
    fn commit_all(mut self) -> Result<(), Error> {
        for s in self.staged.drain(..) {
            std::fs::rename(&s.tmp, &s.final_path)?;
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.armed { return; }
        for s in self.staged.drain(..) {
            let _ = std::fs::remove_file(&s.tmp);
        }
    }
}

fn process<R: Read>(reader: R, manifest: &Manifest, dest: Option<&Path>) -> Result<(), Error> {
    let outer = OuterHasher::new(reader, manifest.payload.size);
    let mut decoder = zstd::stream::read::Decoder::new(outer)?;

    let mut by_path: HashMap<&str, &FileEntry> = HashMap::with_capacity(manifest.files.len());
    for fe in &manifest.files {
        by_path.insert(fe.path(), fe);
    }
    let mut seen: HashSet<String> = HashSet::with_capacity(manifest.files.len());
    let mut guard = CleanupGuard::arm();
    let mut counter: u64 = 0;

    {
        let mut tar = tar::Archive::new(&mut decoder);
        for entry in tar.entries()? {
            let mut entry = entry?;
            counter += 1;
            process_entry(&mut entry, &by_path, &mut seen, &mut guard, dest, counter)?;
        }
    }

    for fe in &manifest.files {
        let key = manifest_to_relative(fe.path())?;
        if !seen.contains(key) {
            return Err(Error::MissingTarEntry(fe.path().to_string()));
        }
    }

    let bufreader = decoder.finish();
    let outer = bufreader.into_inner();
    let (digest, count) = outer.finalize();
    if count != manifest.payload.size {
        return Err(Error::OuterSizeMismatch {
            expected: manifest.payload.size,
            actual: count,
        });
    }
    let actual_hex = hex::encode(digest);
    if actual_hex != manifest.payload.sha256 {
        return Err(Error::OuterSha256Mismatch {
            expected: manifest.payload.sha256.clone(),
            actual: actual_hex,
        });
    }

    guard.commit_all()?;
    Ok(())
}

fn process_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    by_path: &HashMap<&str, &FileEntry>,
    seen: &mut HashSet<String>,
    guard: &mut CleanupGuard,
    dest: Option<&Path>,
    counter: u64,
) -> Result<(), Error> {
    let raw_path = entry.path()?.into_owned();
    let key = normalize_tar_path(&raw_path)?;

    let manifest_key = format!("/{}", key);
    let fe = match by_path.get(manifest_key.as_str()) {
        Some(fe) => *fe,
        None => return Err(Error::ExtraTarEntry(manifest_key)),
    };
    if !seen.insert(key.clone()) {
        return Err(Error::DuplicateTarEntry(manifest_key));
    }

    let tar_type = entry.header().entry_type();
    match fe {
        FileEntry::Regular(r) => extract_regular(entry, r, dest, guard, counter, tar_type),
        FileEntry::Symlink(s) => extract_symlink(entry, s, dest, guard, counter, tar_type),
        FileEntry::Directory(d) => extract_directory(d, dest, tar_type),
    }
}

fn type_name(t: EntryType) -> &'static str {
    match t {
        EntryType::Regular => "regular",
        EntryType::Symlink => "symlink",
        EntryType::Directory => "directory",
        EntryType::Link => "hardlink",
        EntryType::Char => "char-device",
        EntryType::Block => "block-device",
        EntryType::Fifo => "fifo",
        _ => "other",
    }
}

fn extract_regular<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    r: &pkg_format::RegularFile,
    dest: Option<&Path>,
    guard: &mut CleanupGuard,
    counter: u64,
    tar_type: EntryType,
) -> Result<(), Error> {
    if !matches!(tar_type, EntryType::Regular | EntryType::Continuous) {
        return Err(Error::TypeMismatch {
            path: r.path.clone(),
            expected: "regular",
            actual: type_name(tar_type),
        });
    }
    let header_size = entry.header().size()?;
    if header_size != r.size {
        return Err(Error::SizeMismatch {
            path: r.path.clone(),
            expected: r.size,
            actual: header_size,
        });
    }

    let expected_digest = decode_sha256(&r.sha256)?;
    let mut hasher = Sha256::new();
    let mut copied: u64 = 0;

    let mut tmp_state: Option<(PathBuf, PathBuf, std::fs::File)> = None;
    if let Some(dest) = dest {
        let final_path = build_dest_path(dest, &r.path)?;
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = tmp_sibling(&final_path, counter);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        tmp_state = Some((tmp, final_path, f));
    }

    let result = (|| -> Result<(), Error> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 { break; }
            let chunk = &buf[..n];
            copied = copied.checked_add(n as u64).ok_or(Error::OversizedFile {
                path: r.path.clone(),
                declared: r.size,
            })?;
            if copied > r.size {
                return Err(Error::OversizedFile {
                    path: r.path.clone(),
                    declared: r.size,
                });
            }
            hasher.update(chunk);
            if let Some((_, _, f)) = tmp_state.as_mut() {
                f.write_all(chunk)?;
            }
        }
        if copied != r.size {
            return Err(Error::ShortFile {
                path: r.path.clone(),
                declared: r.size,
                actual: copied,
            });
        }
        let actual = hasher.finalize();
        if actual.as_slice() != expected_digest.as_slice() {
            return Err(Error::Sha256Mismatch {
                path: r.path.clone(),
                expected: r.sha256.clone(),
                actual: hex::encode(actual),
            });
        }
        Ok(())
    })();

    match result {
        Ok(()) => {
            if let Some((tmp, final_path, f)) = tmp_state {
                f.sync_all()?;
                drop(f);
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(r.mode))?;
                guard.stage(tmp, final_path);
            }
            Ok(())
        }
        Err(e) => {
            if let Some((tmp, _, f)) = tmp_state {
                drop(f);
                let _ = std::fs::remove_file(&tmp);
            }
            Err(e)
        }
    }
}

fn extract_symlink<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    s: &pkg_format::SymlinkEntry,
    dest: Option<&Path>,
    guard: &mut CleanupGuard,
    counter: u64,
    tar_type: EntryType,
) -> Result<(), Error> {
    if tar_type != EntryType::Symlink {
        return Err(Error::TypeMismatch {
            path: s.path.clone(),
            expected: "symlink",
            actual: type_name(tar_type),
        });
    }
    let tar_target = entry
        .link_name()?
        .ok_or_else(|| Error::MissingSymlinkTarget(s.path.clone()))?;
    let tar_target_str = tar_target
        .to_str()
        .ok_or_else(|| Error::SymlinkTargetMismatch {
            path: s.path.clone(),
            expected: s.target.clone(),
            actual: tar_target.display().to_string(),
        })?;
    if tar_target_str != s.target {
        return Err(Error::SymlinkTargetMismatch {
            path: s.path.clone(),
            expected: s.target.clone(),
            actual: tar_target_str.to_string(),
        });
    }
    if let Some(dest) = dest {
        let final_path = build_dest_path(dest, &s.path)?;
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = tmp_sibling(&final_path, counter);
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&s.target, &tmp)?;
        guard.stage(tmp, final_path);
    }
    Ok(())
}

fn extract_directory(
    d: &pkg_format::DirectoryEntry,
    dest: Option<&Path>,
    tar_type: EntryType,
) -> Result<(), Error> {
    if tar_type != EntryType::Directory {
        return Err(Error::TypeMismatch {
            path: d.path.clone(),
            expected: "directory",
            actual: type_name(tar_type),
        });
    }
    if let Some(dest) = dest {
        let final_path = build_dest_path(dest, &d.path)?;
        std::fs::create_dir_all(&final_path)?;
        std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(d.mode))?;
    }
    Ok(())
}

fn decode_sha256(hex_str: &str) -> Result<[u8; 32], Error> {
    let bytes = hex::decode(hex_str).map_err(|_| Error::BadSha256Hex(hex_str.to_string()))?;
    if bytes.len() != 32 {
        return Err(Error::BadSha256Hex(hex_str.to_string()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
