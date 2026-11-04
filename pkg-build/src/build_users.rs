use std::io::Write;
use std::path::Path;

use crate::Error;
use crate::uid::{BUILD_GID, BUILD_UID, BUILD_USER};

/// Give a sysroot the account tables every build sees: `/etc/{passwd,group}`
/// generated from its own `usr/lib/sysusers.d`, plus a row for the fixed
/// [`BUILD_UID`]. The sandbox binds `<sysroot>/etc` over `/etc`, so without
/// them a name-based install step (`chgrp tty`) fails, and anything calling
/// `getpwuid(getuid())` fails or takes a different path.
///
/// Every builder calls this one function so the tables a rebuild sees are the
/// ones the original build saw. The host `systemd-sysusers` runs because the
/// floor need not ship systemd; `UR_SYSUSERS_BIN` overrides it. The user
/// namespace is what lets it open the floor's 0000 `shadow`.
pub fn build_users(sysroot: &Path) -> Result<(), Error> {
    if sysroot.join("usr/lib/sysusers.d").is_dir() {
        let bin = std::env::var("UR_SYSUSERS_BIN").unwrap_or_else(|_| "systemd-sysusers".into());
        run_sysusers(&bin, sysroot)?;
    }
    let etc = sysroot.join("etc");
    std::fs::create_dir_all(&etc).map_err(|e| users_err(&etc, e))?;
    append_row_if_id_absent(
        &etc.join("passwd"),
        BUILD_UID,
        &format!("{BUILD_USER}:x:{BUILD_UID}:{BUILD_GID}:build sandbox operator:/build:/bin/false\n"),
    )?;
    append_row_if_id_absent(&etc.join("group"), BUILD_GID, &format!("{BUILD_USER}:x:{BUILD_GID}:\n"))
}

fn run_sysusers(bin: &str, sysroot: &Path) -> Result<(), Error> {
    let root_arg = format!("--root={}", sysroot.display());
    let out = std::process::Command::new("unshare")
        .arg("--map-root-user")
        .arg(bin)
        .arg(&root_arg)
        .output()
        .map_err(|e| {
            Error::BuildUsers(format!(
                "unshare --map-root-user {bin} {root_arg}: {e} (the build host needs util-linux \
                 unshare and systemd-sysusers)"
            ))
        })?;
    if !out.status.success() {
        return Err(Error::BuildUsers(format!(
            "unshare --map-root-user {bin} {root_arg} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn users_err(path: &Path, e: std::io::Error) -> Error {
    Error::BuildUsers(format!("{}: {e}", path.display()))
}

fn append_row_if_id_absent(path: &Path, id: u32, row: &str) -> Result<(), Error> {
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(users_err(path, e)),
    };
    let id = id.to_string();
    if existing.lines().any(|l| l.split(':').nth(2) == Some(id.as_str())) {
        return Ok(());
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(row.as_bytes()))
        .map_err(|e| users_err(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_floor_without_sysusers_still_gets_the_build_operator() {
        let td = tempfile::tempdir().unwrap();
        build_users(td.path()).unwrap();
        let passwd = std::fs::read_to_string(td.path().join("etc/passwd")).unwrap();
        let group = std::fs::read_to_string(td.path().join("etc/group")).unwrap();
        assert_eq!(passwd, "build-operator:x:1000:1000:build sandbox operator:/build:/bin/false\n");
        assert_eq!(group, "build-operator:x:1000:\n");
    }

    #[test]
    fn an_existing_row_for_the_build_uid_is_kept() {
        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("etc")).unwrap();
        std::fs::write(td.path().join("etc/passwd"), "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/:/bin/sh\n").unwrap();
        build_users(td.path()).unwrap();
        build_users(td.path()).unwrap();
        let passwd = std::fs::read_to_string(td.path().join("etc/passwd")).unwrap();
        assert_eq!(passwd, "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/:/bin/sh\n");
        let group = std::fs::read_to_string(td.path().join("etc/group")).unwrap();
        assert_eq!(group.matches("build-operator").count(), 1, "idempotent: {group}");
    }

    #[test]
    fn sysusers_generates_the_floor_groups_through_a_0000_gshadow() {
        for bin in ["systemd-sysusers", "unshare"] {
            if std::process::Command::new(bin).arg("--version").output().is_err() {
                eprintln!("skipping: {bin} not on PATH");
                return;
            }
        }
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::tempdir().unwrap();
        let sysroot = td.path();
        let conf_dir = sysroot.join("usr/lib/sysusers.d");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(sysroot.join("etc")).unwrap();
        std::fs::write(conf_dir.join("x.conf"), "g tty 5 - -\n").unwrap();
        // A self-hosted floor ships gshadow 0000: an unprivileged run that
        // fails to map to root cannot open it.
        let gshadow = sysroot.join("etc/gshadow");
        std::fs::write(&gshadow, "root:::\n").unwrap();
        std::fs::set_permissions(&gshadow, std::fs::Permissions::from_mode(0o000)).unwrap();

        build_users(sysroot).unwrap();

        let group = std::fs::read_to_string(sysroot.join("etc/group")).unwrap();
        assert!(group.lines().any(|l| l.starts_with("tty:") && l.contains(":5:")), "{group}");
        assert!(group.lines().any(|l| l == "build-operator:x:1000:"), "{group}");
    }

    #[test]
    fn an_unwritable_account_table_is_an_error_naming_the_path() {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("etc"), b"").unwrap();
        let err = build_users(td.path()).unwrap_err().to_string();
        assert!(err.contains(&td.path().join("etc").display().to_string()), "{err}");

        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("etc/passwd")).unwrap();
        let err = build_users(td.path()).unwrap_err().to_string();
        assert!(err.contains("etc/passwd"), "{err}");

        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("etc/group")).unwrap();
        let err = build_users(td.path()).unwrap_err().to_string();
        assert!(err.contains("etc/group"), "{err}");
    }

    #[test]
    fn a_failing_sysusers_is_an_error_naming_the_command() {
        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("usr/lib/sysusers.d")).unwrap();
        let err = run_sysusers("/nonexistent/systemd-sysusers", td.path()).unwrap_err().to_string();
        assert!(err.contains("/nonexistent/systemd-sysusers"), "{err}");
    }
}
