//! dispatch-tui's services tab reads a daemon's running build by executing
//! its image with `--version` and expecting exactly `<name> <version>`.

use std::process::Command;

#[test]
fn version_flags_print_the_name_and_one_token() {
    for flag in ["--version", "-V"] {
        let out = Command::new(env!("CARGO_BIN_EXE_dispatch-repo-mirror")).arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let v = stdout.trim_end().strip_prefix("dispatch-repo-mirror ").expect(&stdout);
        assert!(!v.is_empty() && !v.contains(char::is_whitespace), "{stdout:?}");
    }
}
