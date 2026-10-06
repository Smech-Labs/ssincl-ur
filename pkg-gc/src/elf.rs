use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ElfError {
    #[error("io error reading {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        source: io::Error,
    },

    #[error("malformed ELF at {path}: {message}")]
    Malformed {
        path: std::path::PathBuf,
        message: String,
    },
}

/// Returns Ok(None) if the file is not ELF (script, text, missing). Errors
/// only on I/O failure or genuinely malformed ELF headers.
pub fn read_deps(path: &Path) -> Result<Option<elf_read::DynInfo>, ElfError> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ElfError::Io {
                path: path.to_path_buf(),
                source: e,
            });
        }
    };
    // magic first: most install-tree files are not ELF and must not be slurped
    let is_elf = elf_read::is_elf_file(&mut f).map_err(|e| ElfError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    if !is_elf {
        return Ok(None);
    }
    // is_elf_file left the cursor at offset 4, so the seeded magic continues the file
    let mut buf = b"\x7fELF".to_vec();
    f.read_to_end(&mut buf).map_err(|e| ElfError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let message = match elf_read::dynamic_deps(&buf) {
        Ok(deps) => return Ok(Some(deps)),
        Err(elf_read::Error::Malformed(message)) => message,
        Err(e) => e.to_string(),
    };
    Err(ElfError::Malformed { path: path.to_path_buf(), message })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elf_read::fixtures::{build_elf32, build_elf64};
    use tempfile::tempdir;

    #[test]
    fn parses_dt_needed_and_dt_soname() {
        let bytes = build_elf64(Some("libfoo.so.2"), &["libc.so.6", "libm.so.6"]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("libfoo.so.2.4.1");
        std::fs::write(&path, &bytes).unwrap();

        let deps = read_deps(&path).unwrap().unwrap();
        assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
        assert_eq!(deps.needed, vec!["libc.so.6", "libm.so.6"]);
    }

    #[test]
    fn elf_with_no_dynamic_section_returns_empty_deps() {
        // dynamic section is mandatory in our builder; for "no DT_NEEDED" we
        // pass an empty list and verify both soname and needed come back empty.
        let bytes = build_elf64(None, &[]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("nodeps.so");
        std::fs::write(&path, &bytes).unwrap();

        let deps = read_deps(&path).unwrap().unwrap();
        assert!(deps.soname.is_none());
        assert!(deps.needed.is_empty());
    }

    #[test]
    fn non_elf_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("script.sh");
        std::fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
        let deps = read_deps(&path).unwrap();
        assert!(deps.is_none());
    }

    #[test]
    fn file_shorter_than_magic_returns_none() {
        // A file with fewer than 4 bytes can't be ELF; the magic read hits
        // EOF and must surface as None, not an error.
        let dir = tempdir().unwrap();
        for body in [&b""[..], &b"\x7f"[..], &b"\x7fEL"[..]] {
            let path = dir.path().join("short");
            std::fs::write(&path, body).unwrap();
            assert!(read_deps(&path).unwrap().is_none());
        }
    }

    #[test]
    fn missing_file_returns_none_not_error() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("missing");
        let deps = read_deps(&path).unwrap();
        assert!(deps.is_none());
    }

    #[test]
    fn unreadable_file_errors_rather_than_none() {
        // Only a NotFound open error collapses to Ok(None); any other open
        // failure (here EACCES via mode 000) must propagate as Err. Replacing
        // the NotFound guard with `true` would swallow it as a missing file.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("noperm.so");
        std::fs::write(&path, b"\x7fELF\x02\x01stuff").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        let result = read_deps(&path);
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        assert!(result.is_err(), "a non-NotFound open error must surface as Err");
    }

    #[test]
    fn parses_elfclass32_dt_needed_and_dt_soname() {
        let bytes = build_elf32(Some("libfoo.so.2"), &["libc.so.6", "libm.so.6"]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("libfoo32.so.2.4.1");
        std::fs::write(&path, &bytes).unwrap();

        let deps = read_deps(&path).unwrap().unwrap();
        assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
        assert_eq!(deps.needed, vec!["libc.so.6", "libm.so.6"]);
    }

    #[test]
    fn elfclass32_with_no_dynamic_entries_returns_empty() {
        let bytes = build_elf32(None, &[]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("nodeps32.so");
        std::fs::write(&path, &bytes).unwrap();

        let deps = read_deps(&path).unwrap().unwrap();
        assert!(deps.soname.is_none());
        assert!(deps.needed.is_empty());
    }

    #[test]
    fn elf_with_only_magic_bytes_errors_on_truncated_ident() {
        // Exactly the four magic bytes -- magic check passes (>= 4 and equal),
        // but EI_CLASS at offset 4 is missing, hitting the "truncated ident"
        // branch in parse().
        let dir = tempdir().unwrap();
        let path = dir.path().join("just-magic.so");
        std::fs::write(&path, b"\x7fELF").unwrap();
        let err = read_deps(&path).err().unwrap();
        assert!(format!("{err:?}").contains("truncated ident"));
    }

    #[test]
    fn elf_dynamic_section_with_unrelated_tags_is_handled() {
        // Build an ELF whose .dynamic section starts with DT_SONAME (0xe) and
        // a DT_NEEDED (0x1). Then patch the first 8 bytes of the dynamic data
        // (the SONAME tag word) to DT_HASH (0x4) -- exercising the wildcard
        // arm in parse_with's match. DT_NEEDED parsing must still produce
        // libc.so.6, proving the wildcard skips cleanly.
        let mut bytes = build_elf64(Some("libtagged.so.1"), &["libc.so.6"]);
        // The fixture lays out: ELF header (64) + shstrtab + dynstr + dynamic.
        // Find the dynamic section by scanning section headers at e_shoff for
        // the entry whose sh_type == SHT_DYNAMIC (6).
        let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let mut dyn_off = None;
        for hdr in (0..4).map(|i| e_shoff + i * 64) {
            let sh_type = u32::from_le_bytes(bytes[hdr + 4..hdr + 8].try_into().unwrap());
            if sh_type == 6 {
                dyn_off =
                    Some(u64::from_le_bytes(bytes[hdr + 24..hdr + 32].try_into().unwrap()) as usize);
                break;
            }
        }
        let dyn_off = dyn_off.expect("dynamic section header");
        bytes[dyn_off..dyn_off + 8].copy_from_slice(&4u64.to_le_bytes());

        let dir = tempdir().unwrap();
        let path = dir.path().join("tagged.so");
        std::fs::write(&path, &bytes).unwrap();

        let deps = read_deps(&path).unwrap().unwrap();
        assert!(deps.soname.is_none(), "DT_HASH must not be read as soname");
        assert_eq!(deps.needed, vec!["libc.so.6"]);
    }

    #[test]
    fn unknown_elf_class_errors() {
        // EI_MAG, EI_CLASS=99 (neither ELFCLASS32 nor ELFCLASS64)
        let dir = tempdir().unwrap();
        let path = dir.path().join("alien.so");
        let mut bytes = vec![0x7f, b'E', b'L', b'F', 99, 1, 1];
        bytes.extend_from_slice(&[0u8; 16]);
        std::fs::write(&path, &bytes).unwrap();
        let err = read_deps(&path).err().unwrap();
        assert!(format!("{err:?}").contains("Malformed"));
    }

    #[test]
    fn truncated_elf_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("truncated.so");
        std::fs::write(&path, b"\x7fELF\x02\x01\x01").unwrap();
        let err = read_deps(&path).err().unwrap();
        let s = format!("{err:?}");
        assert!(s.contains("Malformed") || s.contains("Io"), "got {s}");
    }

    #[test]
    fn directory_path_errors_as_io() {
        let dir = tempdir().unwrap();
        let result = read_deps(dir.path());
        assert!(matches!(result, Err(ElfError::Io { .. })), "got {result:?}");
    }
}
