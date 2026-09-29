//! `pkg keygen`: the per-contributor key `pkg build` signs with -- every
//! manifest it emits and the TUF metadata of the repo it publishes into.
//!
//! One key per contributor rather than one per build: a throwaway key would
//! make every build a new, unrelated trust root, and a consumer could never
//! pin the repo once and keep pulling from it.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use pkg_sign::PrivateKey;

use crate::cli::KeygenArgs;
use crate::cmd::{Ctx, Error};

const KEY_FILE: &str = "build.key";

/// `$XDG_CONFIG_HOME/pkg/build.key`, else `~/.config/pkg/build.key`.
pub(crate) fn build_key_path() -> Result<PathBuf, Error> {
    key_path_from(
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
    .ok_or_else(|| {
        Error::Build(
            "neither XDG_CONFIG_HOME nor HOME is set, so there is no build key path".into(),
        )
    })
}

fn key_path_from(xdg: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    // The XDG spec says a relative XDG_CONFIG_HOME is invalid and ignored.
    let base = match xdg.filter(|v| Path::new(v).is_absolute()) {
        Some(v) => PathBuf::from(v),
        None => PathBuf::from(home.filter(|h| !h.is_empty())?).join(".config"),
    };
    Some(base.join("pkg").join(KEY_FILE))
}

pub(crate) fn load_build_key() -> Result<(PathBuf, PrivateKey), Error> {
    let path = build_key_path()?;
    let key = load_build_key_at(&path)?;
    Ok((path, key))
}

fn load_build_key_at(path: &Path) -> Result<PrivateKey, Error> {
    read_key(path).map_err(|e| match e {
        Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            Error::Build(format!("no build key at {}; create one with `pkg keygen`", path.display()))
        }
        other => other,
    })
}

/// A key file: 32 raw bytes, the Ed25519 seed. The build key, `pkg sign
/// --key` and `bundle create --sign-key` all use this format.
pub(crate) fn read_key(path: &Path) -> Result<PrivateKey, Error> {
    let bytes = zeroize::Zeroizing::new(
        std::fs::read(path).map_err(|source| Error::Io { path: path.to_path_buf(), source })?,
    );
    if bytes.len() != 32 {
        return Err(Error::InvalidArg(format!(
            "{} is {} bytes; a key file is 32 raw bytes, the Ed25519 seed",
            path.display(),
            bytes.len()
        )));
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    // pkg-sign takes the seed by value, which leaves one unzeroed stack copy;
    // a slice constructor there would close it.
    Ok(PrivateKey::from_bytes(*seed))
}

/// Stage at 0600 and move into place. Without `force` the move is a hard
/// link, which fails if the key appeared meanwhile, so an existing key is
/// never replaced by a race either.
fn write_key(path: &Path, key: &PrivateKey, force: bool) -> Result<(), Error> {
    let io = |p: &Path| {
        let p = p.to_path_buf();
        move |source| Error::Io { path: p, source }
    };
    if !force && path.exists() {
        return Err(exists(path));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    let tmp = path.with_extension("key.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io(&tmp))?;
    f.write_all(key.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(io(&tmp))?;
    drop(f);
    let placed = if force {
        std::fs::rename(&tmp, path)
    } else {
        std::fs::hard_link(&tmp, path).and_then(|()| std::fs::remove_file(&tmp))
    };
    placed.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            exists(path)
        } else {
            Error::Io {
                path: path.to_path_buf(),
                source: e,
            }
        }
    })
}

fn exists(path: &Path) -> Error {
    Error::Build(format!(
        "{} already exists; --force replaces it, and every repo signed with the old \
         key then needs its trust anchor re-pinned by whoever consumes it",
        path.display()
    ))
}

pub fn run(ctx: &Ctx, args: KeygenArgs) -> Result<(), Error> {
    let path = build_key_path()?;
    let (pk, sk) = pkg_sign::generate();
    write_key(&path, &sk, args.force)?;
    let public_key = pkg_sign::encode_pubkey(&pk);
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "path": path.display().to_string(),
            "public_key": public_key,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!("wrote build key {}", path.display());
        println!("  public key {public_key}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn xdg_config_home_wins_over_home() {
        assert_eq!(
            key_path_from(Some("/x/cfg"), Some("/home/u")).unwrap(),
            PathBuf::from("/x/cfg/pkg/build.key")
        );
    }

    #[test]
    fn relative_or_empty_xdg_falls_back_to_home() {
        for xdg in [None, Some(""), Some("rel/cfg")] {
            assert_eq!(
                key_path_from(xdg, Some("/home/u")).unwrap(),
                PathBuf::from("/home/u/.config/pkg/build.key"),
                "{xdg:?}"
            );
        }
    }

    #[test]
    fn no_xdg_and_no_home_is_no_path() {
        assert!(key_path_from(None, None).is_none());
        assert!(key_path_from(None, Some("")).is_none());
    }

    #[test]
    fn written_key_reads_back_as_the_same_key_at_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cfg/pkg/build.key");
        let (pk, sk) = pkg_sign::generate();
        write_key(&path, &sk, false).unwrap();
        assert_eq!(read_key(&path).unwrap().public_key(), pk);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!path.with_extension("key.tmp").exists());
    }

    #[test]
    fn an_existing_key_survives_without_force_and_is_replaced_with_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("build.key");
        let (first, sk1) = pkg_sign::generate();
        write_key(&path, &sk1, false).unwrap();
        let (_, sk2) = pkg_sign::generate();
        let e = write_key(&path, &sk2, false).unwrap_err().to_string();
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(read_key(&path).unwrap().public_key(), first);
        write_key(&path, &sk2, true).unwrap();
        assert_eq!(read_key(&path).unwrap().public_key(), sk2.public_key());
    }

    #[test]
    fn a_missing_build_key_points_at_keygen_and_a_named_one_does_not() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("build.key");
        let e = load_build_key_at(&path).unwrap_err().to_string();
        assert!(e.contains("pkg keygen"), "{e}");
        let e = read_key(&path).unwrap_err().to_string();
        assert!(!e.contains("pkg keygen") && e.contains("build.key"), "{e}");
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("build.key");
        std::fs::write(&path, [7u8; 31]).unwrap();
        let e = read_key(&path).unwrap_err().to_string();
        assert!(e.contains("31 bytes"), "{e}");
    }
}
