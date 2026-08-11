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
/// On-disk format of the base image's `-drive`. The Fedora fixture is
/// qcow2; a raw ext4/disk image (e.g. compose-disk's Milestone A output)
/// is `Raw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskFormat {
    Qcow2,
    Raw,
}

impl DiskFormat {
    fn as_str(self) -> &'static str {
        match self {
            DiskFormat::Qcow2 => "qcow2",
            DiskFormat::Raw => "raw",
        }
    }
}

/// Where the guest's first serial port goes. `Null` discards it (the
/// SSH-driven path); `File` captures it so a console-driven boot can
/// watch for a login prompt / marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Serial {
    Null,
    File(PathBuf),
}

/// Optional direct-kernel boot: hand qemu a host kernel (and optional
/// initrd) plus a cmdline via `-kernel`/`-initrd`/`-append`, bypassing a
/// bootloader. Used by the Milestone A spike (no bootloader yet); the
/// SSH path leaves this `None` and boots the disk's own bootloader.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct DirectKernel {
    pub(crate) kernel: PathBuf,
    pub(crate) initrd: Option<PathBuf>,
    pub(crate) append: Option<String>,
}

/// Aarch64 needs UEFI firmware (`firmware`); x86_64 boots with the
/// built-in SeaBIOS and leaves it `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QemuLaunch {
    pub(crate) arch: Arch,
    pub(crate) base_image: PathBuf,
    pub(crate) disk_format: DiskFormat,
    pub(crate) memory_mib: u32,
    pub(crate) smp: u32,
    pub(crate) qmp_socket: PathBuf,
    pub(crate) ssh_port: u16,
    pub(crate) accel: Accel,
    pub(crate) firmware: Option<PathBuf>,
    pub(crate) serial: Serial,
    pub(crate) direct_kernel: Option<DirectKernel>,
    /// A cloud-config seed volume to attach read-only as a CD-ROM. The guest
    /// finds it by filesystem label, not by device path, so which controller
    /// it lands on does not matter -- but it has to be a device the guest's
    /// builtin drivers can see before udev has loaded anything, which for
    /// these images means the ATA/`sr_mod` path, not virtio-scsi.
    pub(crate) cdrom: Option<PathBuf>,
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
        drive.push(format!(
            ",if=virtio,format={},snapshot=on",
            self.disk_format.as_str()
        ));
        a.push(drive);

        if let Some(iso) = &self.cdrom {
            a.push("-drive".into());
            let mut seed = OsString::from("file=");
            seed.push(iso.as_os_str());
            seed.push(",if=none,id=seed,format=raw,readonly=on");
            a.push(seed);
            a.push("-device".into());
            a.push("ide-cd,drive=seed".into());
        }

        if let Some(dk) = &self.direct_kernel {
            a.push("-kernel".into());
            a.push(dk.kernel.as_os_str().into());
            if let Some(append) = &dk.append {
                a.push("-append".into());
                a.push(append.into());
            }
            if let Some(initrd) = &dk.initrd {
                a.push("-initrd".into());
                a.push(initrd.as_os_str().into());
            }
        }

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
        match &self.serial {
            Serial::Null => a.push("null".into()),
            Serial::File(path) => {
                let mut sink = OsString::from("file:");
                sink.push(path.as_os_str());
                a.push(sink);
            }
        }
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
            disk_format: DiskFormat::Qcow2,
            memory_mib: 1024,
            smp: 2,
            qmp_socket: PathBuf::from("/tmp/qmp.sock"),
            ssh_port: 2222,
            accel: Accel::KvmOrTcg,
            firmware: None,
            serial: Serial::Null,
            direct_kernel: None,
            cdrom: None,
        }
    }

    fn arm() -> QemuLaunch {
        QemuLaunch {
            arch: Arch::Aarch64,
            base_image: PathBuf::from("/img/alpine.qcow2"),
            disk_format: DiskFormat::Qcow2,
            memory_mib: 2048,
            smp: 4,
            qmp_socket: PathBuf::from("/run/qmp"),
            ssh_port: 6789,
            accel: Accel::Tcg,
            firmware: Some(PathBuf::from("/usr/share/edk2/aarch64/QEMU_EFI.fd")),
            serial: Serial::Null,
            direct_kernel: None,
            cdrom: None,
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

    #[test]
    fn raw_disk_format_lands_in_drive() {
        let mut l = x86();
        l.disk_format = DiskFormat::Raw;
        assert!(flag_value(&l, "-drive").contains("format=raw"));
    }

    #[test]
    fn serial_null_by_default_file_when_set() {
        assert_eq!(flag_value(&x86(), "-serial"), "null");
        let mut l = x86();
        l.serial = Serial::File(PathBuf::from("/run/serial.log"));
        assert_eq!(flag_value(&l, "-serial"), "file:/run/serial.log");
    }

    #[test]
    fn direct_kernel_emits_kernel_append_initrd_when_present() {
        let mut l = x86();
        l.direct_kernel = Some(DirectKernel {
            kernel: PathBuf::from("/boot/vmlinuz"),
            initrd: Some(PathBuf::from("/boot/initrd.img")),
            append: Some("root=/dev/vda rw console=ttyS0".to_string()),
        });
        assert_eq!(flag_value(&l, "-kernel"), "/boot/vmlinuz");
        assert_eq!(flag_value(&l, "-append"), "root=/dev/vda rw console=ttyS0");
        assert_eq!(flag_value(&l, "-initrd"), "/boot/initrd.img");
    }

    #[test]
    fn direct_kernel_omits_optional_append_and_initrd() {
        let mut l = x86();
        l.direct_kernel = Some(DirectKernel {
            kernel: PathBuf::from("/boot/vmlinuz"),
            initrd: None,
            append: None,
        });
        let args = argv_strs(&l);
        assert!(args.iter().any(|a| a == "-kernel"));
        assert!(!args.iter().any(|a| a == "-append"));
        assert!(!args.iter().any(|a| a == "-initrd"));
    }

    #[test]
    fn no_kernel_flag_without_direct_kernel() {
        let args = argv_strs(&x86());
        assert!(!args.iter().any(|a| a == "-kernel"));
    }

    #[test]
    fn cdrom_attaches_read_only_on_the_ide_path() {
        let mut l = x86();
        l.cdrom = Some(PathBuf::from("/tmp/seed.iso"));
        let args = argv_strs(&l);
        let seed = args
            .iter()
            .find(|a| a.contains("seed.iso"))
            .expect("no seed drive");
        assert!(seed.contains("if=none,id=seed"), "{seed}");
        assert!(seed.contains("format=raw"), "{seed}");
        // Read-only because the guest must not be able to alter its own seed,
        // and because qemu otherwise warns about a writable CD-ROM.
        assert!(seed.contains("readonly=on"), "{seed}");
        assert!(args.iter().any(|a| a == "ide-cd,drive=seed"), "{args:?}");
    }

    #[test]
    fn the_seed_drive_does_not_displace_the_root_disk() {
        let mut l = x86();
        l.cdrom = Some(PathBuf::from("/tmp/seed.iso"));
        let args = argv_strs(&l);
        let drives: Vec<&String> = args
            .iter()
            .enumerate()
            .filter(|(i, _)| *i > 0 && args[i - 1] == "-drive")
            .map(|(_, a)| a)
            .collect();
        assert_eq!(drives.len(), 2, "{args:?}");
        assert!(drives[0].contains("fedora.qcow2") && drives[0].contains("if=virtio"));
        assert!(drives[1].contains("seed.iso"));
    }

    #[test]
    fn no_seed_drive_without_a_cdrom() {
        let args = argv_strs(&x86());
        assert!(!args.iter().any(|a| a.contains("ide-cd")), "{args:?}");
    }
}
