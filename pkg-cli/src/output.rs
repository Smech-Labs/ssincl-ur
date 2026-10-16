pub fn report_error(err: &crate::cmd::Error, json: bool) {
    // The failure may well have come from the fetch the progress line is
    // reporting; the message goes on a clean line, not on top of it.
    crate::common::progress::clear();
    if json {
        let payload = serde_json::json!({
            "ok": false,
            "error": err.to_string(),
            "version": version_stamp::VERSION,
        });
        eprintln!("{}", payload);
    } else {
        eprintln!("error: {}", err);
        if let Some(hint) = denied_hint(err, rustix::process::geteuid().is_root(), std::env::args_os()) {
            eprintln!("{hint}");
        }
        eprintln!("{}", version_line());
    }
}

/// The last line of every failure: a report pasted from a terminal says which
/// build it came from.
pub fn version_line() -> String {
    format!("version: pkg-{}", version_stamp::VERSION)
}

/// Root denied is a broken mode on disk, not a missing sudo; only an
/// unprivileged caller is told to retry as root.
pub fn denied_hint<A: Into<std::ffi::OsString>>(
    err: &crate::cmd::Error,
    root: bool,
    argv: impl IntoIterator<Item = A>,
) -> Option<String> {
    if root || !err.is_denied() {
        return None;
    }
    let mut argv = argv.into_iter().map(Into::into).collect::<Vec<std::ffi::OsString>>();
    if let Some(first) = argv.first_mut() {
        *first = "pkg".into();
    }
    Some(format!(
        "hint: run it as root: sudo {}",
        crate::common::history::command_line(argv)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::Error;

    fn denied() -> Error {
        pkg_state::Error::Io {
            path: "/var/lib/pkg/.lock".into(),
            source: std::io::Error::from_raw_os_error(libc::EACCES),
        }
        .into()
    }

    #[test]
    fn a_denied_store_reads_as_permission_denied_with_a_sudo_hint() {
        let err = denied();
        assert_eq!(err.to_string(), "permission denied: /var/lib/pkg/.lock");
        let hint = denied_hint(&err, false, ["/usr/bin/pkg", "install", "a b"]).unwrap();
        assert_eq!(hint, "hint: run it as root: sudo pkg install 'a b'");
    }

    #[test]
    fn root_and_other_failures_get_no_hint() {
        assert_eq!(denied_hint(&denied(), true, ["pkg", "upgrade"]), None);
        let gone: Error = pkg_state::Error::Io {
            path: "/x".into(),
            source: std::io::ErrorKind::NotFound.into(),
        }
        .into();
        assert!(gone.to_string().starts_with("state: io error"), "{gone}");
        assert_eq!(denied_hint(&gone, false, ["pkg", "upgrade"]), None);
    }

    // A refusal pkg-state constructed itself says why; plain EACCES does not.
    #[test]
    fn a_constructed_refusal_keeps_its_reason() {
        let err: Error = pkg_state::Error::Lock {
            path: "/s/.lock".into(),
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "lock file is owned by uid 0, not by us",
            ),
        }
        .into();
        assert_eq!(
            err.to_string(),
            "permission denied: /s/.lock: lock file is owned by uid 0, not by us"
        );
    }

    #[test]
    fn a_denied_install_state_is_unwrapped_and_io_denied_gets_the_hint() {
        let err: Error = pkg_install::Error::State {
            path: "/s".into(),
            source: pkg_state::Error::Io {
                path: "/s/.lock".into(),
                source: std::io::Error::from_raw_os_error(libc::EACCES),
            },
        }
        .into();
        assert!(matches!(err, Error::Denied { .. }), "{err}");
        let io = Error::Io {
            path: "/etc/pkg/pins.d".into(),
            source: std::io::Error::from_raw_os_error(libc::EACCES),
        };
        assert!(denied_hint(&io, false, ["pkg", "pin", "a"]).is_some());
        assert!(denied_hint(&Error::NeedsRoot("x".into()), false, ["pkg"]).is_some());
    }
}
