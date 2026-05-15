//! qemu-system command-line builder.
//!
//! Pure argv construction: no spawning, no I/O. The output is what
//! the wiring layer in `vm.rs` will hand to
//! `std::process::Command::new(binary).args(argv)`.

use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arch {
    X86_64,
    Aarch64,
}

// Kvm + Tcg are kept for the eventual "force-mode" knob (e.g.
// TEST_VM_ACCEL=kvm for performance-gated tests that should not
// silently fall back to TCG); production currently uses KvmOrTcg
// only. The cmdline builder tests cover every variant.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Accel {
    Kvm,
    Tcg,
    KvmOrTcg,
}

/// Inputs to a qemu-system invocation.
///
/// `snapshot=on` is always set on the base drive: writes go to a
/// temporary overlay so the base image stays byte-identical across
/// runs (CI determinism). Internal qcow2 snapshots driven over QMP
/// (`snapshot-save` / `snapshot-load`) live in the overlay for the
/// lifetime of the qemu process.
///
/// Aarch64 needs UEFI firmware (`firmware`); x86_64 boots with the
/// built-in SeaBIOS and leaves it `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QemuLaunch {
    pub(crate) arch: Arch,
    pub(crate) base_image: PathBuf,
    pub(crate) memory_mib: u32,
    pub(crate) smp: u32,
    pub(crate) qmp_socket: PathBuf,
    pub(crate) ssh_port: u16,
    pub(crate) accel: Accel,
    pub(crate) firmware: Option<PathBuf>,
}

impl QemuLaunch {
    pub(crate) fn binary(&self) -> &'static str {
        match self.arch {
            Arch::X86_64 => "qemu-system-x86_64",
            Arch::Aarch64 => "qemu-system-aarch64",
        }
    }

    pub(crate) fn argv(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();

        a.push("-machine".into());
        a.push(format!("{},accel={}", self.machine_spec(), self.accel_spec()).into());
        a.push("-cpu".into());
        a.push(self.cpu_spec().into());
        a.push("-m".into());
        a.push(format!("{}M", self.memory_mib).into());
        a.push("-smp".into());
        a.push(self.smp.to_string().into());

        a.push("-drive".into());
        let mut drive = OsString::from("file=");
        drive.push(self.base_image.as_os_str());
        drive.push(",if=virtio,format=qcow2,snapshot=on");
        a.push(drive);

        a.push("-device".into());
        a.push("virtio-net-pci,netdev=n0".into());
        a.push("-netdev".into());
        a.push(format!("user,id=n0,hostfwd=tcp:127.0.0.1:{}-:22", self.ssh_port).into());

        a.push("-qmp".into());
        let mut qmp = OsString::from("unix:");
        qmp.push(self.qmp_socket.as_os_str());
        qmp.push(",server=on,wait=off");
        a.push(qmp);

        a.push("-nographic".into());
        a.push("-serial".into());
        a.push("null".into());
        a.push("-monitor".into());
        a.push("none".into());

        if let Some(fw) = &self.firmware {
            a.push("-bios".into());
            a.push(fw.as_os_str().into());
        }

        a
    }

    fn machine_spec(&self) -> &'static str {
        match self.arch {
            Arch::X86_64 => "type=q35",
            Arch::Aarch64 => "type=virt,gic-version=max",
        }
    }

    fn accel_spec(&self) -> &'static str {
        match self.accel {
            Accel::Kvm => "kvm",
            Accel::Tcg => "tcg",
            Accel::KvmOrTcg => "kvm:tcg",
        }
    }

    fn cpu_spec(&self) -> &'static str {
        match self.accel {
            Accel::Kvm => "host",
            Accel::Tcg | Accel::KvmOrTcg => "max",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x86() -> QemuLaunch {
        QemuLaunch {
            arch: Arch::X86_64,
            base_image: PathBuf::from("/img/fedora.qcow2"),
            memory_mib: 1024,
            smp: 2,
            qmp_socket: PathBuf::from("/tmp/qmp.sock"),
            ssh_port: 2222,
            accel: Accel::KvmOrTcg,
            firmware: None,
        }
    }

    fn arm() -> QemuLaunch {
        QemuLaunch {
            arch: Arch::Aarch64,
            base_image: PathBuf::from("/img/alpine.qcow2"),
            memory_mib: 2048,
            smp: 4,
            qmp_socket: PathBuf::from("/run/qmp"),
            ssh_port: 6789,
            accel: Accel::Tcg,
            firmware: Some(PathBuf::from("/usr/share/edk2/aarch64/QEMU_EFI.fd")),
        }
    }

    fn argv_strs(launch: &QemuLaunch) -> Vec<String> {
        launch
            .argv()
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    fn flag_value(launch: &QemuLaunch, flag: &str) -> String {
        let args = argv_strs(launch);
        let i = args.iter().position(|a| a == flag).expect("flag not found");
        args[i + 1].clone()
    }

    #[test]
    fn binary_per_arch() {
        assert_eq!(x86().binary(), "qemu-system-x86_64");
        assert_eq!(arm().binary(), "qemu-system-aarch64");
    }

    #[test]
    fn machine_type_per_arch() {
        assert!(flag_value(&x86(), "-machine").starts_with("type=q35,"));
        assert!(
            flag_value(&arm(), "-machine").starts_with("type=virt,gic-version=max,")
        );
    }

    #[test]
    fn accel_strings_round_trip() {
        // The accelerator is folded into `-machine accel=...` rather
        // than emitted as a standalone `-accel` flag: qemu only
        // accepts the `kvm:tcg` colon fallback on the `-machine`
        // form (the bare `-accel` switch rejects it as an invalid
        // accelerator). See qemu-system-x86_64 v10.1.
        let mut l = x86();
        l.accel = Accel::Kvm;
        assert!(flag_value(&l, "-machine").ends_with(",accel=kvm"));
        l.accel = Accel::Tcg;
        assert!(flag_value(&l, "-machine").ends_with(",accel=tcg"));
        l.accel = Accel::KvmOrTcg;
        assert!(flag_value(&l, "-machine").ends_with(",accel=kvm:tcg"));
    }

    #[test]
    fn no_bare_accel_flag_emitted() {
        // Regression: qemu rejects `-accel kvm:tcg`; the accel must
        // travel inside `-machine accel=...`.
        let args = argv_strs(&x86());
        assert!(!args.iter().any(|a| a == "-accel"));
    }

    #[test]
    fn cpu_host_under_kvm_max_otherwise() {
        let mut l = x86();
        l.accel = Accel::Kvm;
        assert_eq!(flag_value(&l, "-cpu"), "host");
        l.accel = Accel::Tcg;
        assert_eq!(flag_value(&l, "-cpu"), "max");
        l.accel = Accel::KvmOrTcg;
        assert_eq!(flag_value(&l, "-cpu"), "max");
    }

    #[test]
    fn memory_and_smp_formatting() {
        assert_eq!(flag_value(&x86(), "-m"), "1024M");
        assert_eq!(flag_value(&x86(), "-smp"), "2");
    }

    #[test]
    fn drive_keeps_base_image_immutable() {
        let drive = flag_value(&x86(), "-drive");
        assert!(drive.contains("file=/img/fedora.qcow2"));
        assert!(drive.contains("if=virtio"));
        assert!(drive.contains("format=qcow2"));
        assert!(drive.contains("snapshot=on"));
    }

    #[test]
    fn netdev_forwards_ssh_port_to_guest_22() {
        assert_eq!(
            flag_value(&x86(), "-netdev"),
            "user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22"
        );
        assert!(flag_value(&arm(), "-netdev").ends_with(":6789-:22"));
    }

    #[test]
    fn qmp_socket_uses_unix_server_no_wait() {
        assert_eq!(
            flag_value(&x86(), "-qmp"),
            "unix:/tmp/qmp.sock,server=on,wait=off"
        );
    }

    #[test]
    fn headless_serial_and_monitor_silenced() {
        let args = argv_strs(&x86());
        assert!(args.iter().any(|a| a == "-nographic"));
        assert_eq!(flag_value(&x86(), "-serial"), "null");
        assert_eq!(flag_value(&x86(), "-monitor"), "none");
    }

    #[test]
    fn firmware_emits_bios_flag_when_present() {
        assert_eq!(
            flag_value(&arm(), "-bios"),
            "/usr/share/edk2/aarch64/QEMU_EFI.fd"
        );
    }

    #[test]
    fn firmware_omitted_emits_no_bios_flag() {
        let args = argv_strs(&x86());
        assert!(!args.iter().any(|a| a == "-bios"));
    }
}
