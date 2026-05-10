//! ssh / scp command-line builders for talking to the qemu guest.
//!
//! Pure argv construction; the wiring layer in `vm.rs` runs these
//! through `std::process::Command::new(SSH_BIN).args(argv)` (and
//! likewise for scp). Common options force a non-interactive,
//! non-host-key-checking, non-prompting connection -- each VM boot
//! regenerates host keys, so persistent host-key tracking would
//! just produce false positives. `BatchMode=yes` makes auth
//! failures fail fast instead of waiting on a tty prompt.

#![allow(dead_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub(crate) const SSH_BIN: &str = "ssh";
pub(crate) const SCP_BIN: &str = "scp";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshTarget {
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) key_path: PathBuf,
}

impl SshTarget {
    pub(crate) fn ssh_argv(&self, command: &str) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        a.push("-p".into());
        a.push(self.port.to_string().into());
        a.push("-i".into());
        a.push(self.key_path.as_os_str().into());
        push_common_options(&mut a);
        a.push(format!("{}@{}", self.user, self.host).into());
        a.push("--".into());
        a.push(command.into());
        a
    }

    pub(crate) fn scp_to_argv(&self, src: &Path, dest: &Path) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        self.push_scp_prefix(&mut a);
        a.push(src.as_os_str().into());
        a.push(self.remote_target(dest));
        a
    }

    pub(crate) fn scp_from_argv(&self, src: &Path, dest: &Path) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        self.push_scp_prefix(&mut a);
        a.push(self.remote_target(src));
        a.push(dest.as_os_str().into());
        a
    }

    fn push_scp_prefix(&self, a: &mut Vec<OsString>) {
        a.push("-P".into());
        a.push(self.port.to_string().into());
        a.push("-i".into());
        a.push(self.key_path.as_os_str().into());
        push_common_options(a);
    }

    fn remote_target(&self, path: &Path) -> OsString {
        let mut s = OsString::from(format!("{}@{}:", self.user, self.host));
        s.push(path.as_os_str());
        s
    }
}

fn push_common_options(a: &mut Vec<OsString>) {
    for opt in [
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "LogLevel=ERROR",
        "BatchMode=yes",
        "ConnectTimeout=5",
    ] {
        a.push("-o".into());
        a.push(opt.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> SshTarget {
        SshTarget {
            user: "root".to_string(),
            host: "127.0.0.1".to_string(),
            port: 2222,
            key_path: PathBuf::from("/run/test-vm/id_ed25519"),
        }
    }

    fn argv_strs(argv: Vec<OsString>) -> Vec<String> {
        argv.into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    fn flag_value(args: &[String], flag: &str) -> String {
        let i = args.iter().position(|a| a == flag).expect("flag not found");
        args[i + 1].clone()
    }

    fn collect_o_options(args: &[String]) -> Vec<String> {
        args.windows(2)
            .filter_map(|w| (w[0] == "-o").then(|| w[1].clone()))
            .collect()
    }

    #[test]
    fn ssh_argv_carries_port_key_target_and_command() {
        let args = argv_strs(target().ssh_argv("uname -a"));
        assert_eq!(flag_value(&args, "-p"), "2222");
        assert_eq!(flag_value(&args, "-i"), "/run/test-vm/id_ed25519");
        assert!(args.iter().any(|a| a == "root@127.0.0.1"));

        let dash = args.iter().position(|a| a == "--").expect("missing --");
        assert_eq!(args[dash + 1], "uname -a");
    }

    #[test]
    fn ssh_argv_passes_command_after_double_dash() {
        // The -- guards against `command` ever being parsed as an
        // ssh option, even if a future caller passes one starting
        // with "-".
        let args = argv_strs(target().ssh_argv("--help"));
        let dash = args.iter().position(|a| a == "--").expect("missing --");
        assert_eq!(args[dash + 1], "--help");
    }

    #[test]
    fn ssh_common_options_are_test_vm_appropriate() {
        let args = argv_strs(target().ssh_argv("true"));
        let opts = collect_o_options(&args);
        assert!(opts.iter().any(|s| s == "StrictHostKeyChecking=no"));
        assert!(opts.iter().any(|s| s == "UserKnownHostsFile=/dev/null"));
        assert!(opts.iter().any(|s| s == "BatchMode=yes"));
        assert!(opts.iter().any(|s| s == "LogLevel=ERROR"));
        assert!(opts.iter().any(|s| s == "ConnectTimeout=5"));
    }

    #[test]
    fn scp_to_uses_capital_p_and_remote_destination() {
        let args = argv_strs(
            target().scp_to_argv(&PathBuf::from("/host/file"), &PathBuf::from("/guest/dest")),
        );
        assert_eq!(flag_value(&args, "-P"), "2222");
        assert!(!args.iter().any(|a| a == "-p"));
        assert!(args.iter().any(|a| a == "/host/file"));
        assert!(args.iter().any(|a| a == "root@127.0.0.1:/guest/dest"));
    }

    #[test]
    fn scp_from_remote_source_then_local_destination() {
        let args = argv_strs(
            target().scp_from_argv(&PathBuf::from("/guest/src"), &PathBuf::from("/host/dest")),
        );
        assert_eq!(flag_value(&args, "-P"), "2222");
        let src_pos = args
            .iter()
            .position(|a| a == "root@127.0.0.1:/guest/src")
            .expect("remote src missing");
        let dest_pos = args
            .iter()
            .position(|a| a == "/host/dest")
            .expect("local dest missing");
        assert!(src_pos < dest_pos, "remote source must precede local dest");
    }

    #[test]
    fn scp_common_options_match_ssh() {
        let scp_to = collect_o_options(&argv_strs(
            target().scp_to_argv(&PathBuf::from("/a"), &PathBuf::from("/b")),
        ));
        let scp_from = collect_o_options(&argv_strs(
            target().scp_from_argv(&PathBuf::from("/a"), &PathBuf::from("/b")),
        ));
        let ssh = collect_o_options(&argv_strs(target().ssh_argv("true")));
        assert_eq!(scp_to, ssh);
        assert_eq!(scp_from, ssh);
    }

    #[test]
    fn binaries_are_ssh_and_scp() {
        assert_eq!(SSH_BIN, "ssh");
        assert_eq!(SCP_BIN, "scp");
    }
}
