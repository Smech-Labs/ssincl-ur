//! Shared process helpers for the mkfs-style offline backends (slice,
//! disk). The classification decisions live here once; each backend maps
//! [`spawn_missing`] to its own tool-specific "missing" error variant.

/// Process exit code, normalizing signal death (no numeric code) to
/// `-1`. Pure, so the signal-death default is unit-testable.
pub fn exit_code(status: &std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

/// Whether a process-spawn `io::Error` means the binary was absent from
/// PATH. Backends translate this into their distinct missing-tool error;
/// the NotFound-vs-other split is shared and tested once here.
pub fn spawn_missing(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn spawn_missing_true_for_notfound() {
        assert!(spawn_missing(&std::io::Error::from(std::io::ErrorKind::NotFound)));
    }

    #[test]
    fn spawn_missing_false_for_other_kinds() {
        assert!(!spawn_missing(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
    }

    #[test]
    fn exit_code_returns_real_code_on_normal_exit() {
        let status = Command::new("sh").arg("-c").arg("exit 3").status().unwrap();
        assert_eq!(exit_code(&status), 3);
    }

    #[test]
    fn exit_code_defaults_to_minus_one_on_signal_death() {
        // `kill -TERM $$` terminates by signal, so `code()` is None and
        // the default must be the negative sentinel, not 1.
        let status = Command::new("sh").arg("-c").arg("kill -TERM $$").status().unwrap();
        assert!(status.code().is_none(), "expected signal death, got {status:?}");
        assert_eq!(exit_code(&status), -1);
    }
}
