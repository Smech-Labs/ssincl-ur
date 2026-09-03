//! libvirt domain XML for a composed Ur Project image.
//!
//! The qemu path in this crate is for tests: it boots, asserts, and throws the
//! guest away. This is for the other thing -- an image you want to keep, log
//! into, and look at. libvirt gives that for free: `virsh console <name>` for
//! the serial port and `virt-viewer <name>` for the graphical one, both
//! attachable long after whatever composed the image has exited.
//!
//! Both consoles matter and for different reasons. The serial port is where
//! everything with `StandardOutput=journal+console` reports (which on these
//! images is instance-setup, deliberately), and it is where the getty lives
//! that `systemd-getty-generator` instantiates from the `console=ttyS0`
//! argument. The graphical one is what shows the firmware and the sd-boot menu,
//! neither of which reaches the serial port before the kernel starts.
//!
//! Rendering only: nothing here defines, starts, or touches a domain.

use std::path::PathBuf;

/// What to render. Deliberately small -- everything absent from here is a
/// libvirt default we have no reason to override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    pub name: String,
    /// The instance's own disk. Not the composed artifact: a running guest
    /// writes to this, and the composed image must stay the thing that was
    /// composed.
    pub disk: PathBuf,
    /// Cloud-config seed, attached read-only as a CD-ROM.
    pub seed_iso: Option<PathBuf>,
    pub memory_mib: u32,
    pub vcpus: u32,
    /// Read-only UEFI firmware. These images boot themselves through
    /// systemd-boot, so this is not optional in practice.
    pub loader: PathBuf,
    /// Writable copy of the firmware's variable store, per domain.
    pub nvram_template: PathBuf,
    /// libvirt network to attach to. `default` is the NAT network every
    /// stock install has.
    pub network: String,
    /// Identity to keep when redefining a domain that already exists.
    ///
    /// Absent for a new domain -- libvirt allocates both, and pinning them in a
    /// descriptor would make two VMs from it collide. Present when rebuilding
    /// one: `virsh define` refuses a name it already knows under a different
    /// uuid, and a regenerated MAC would move the guest to a new DHCP lease,
    /// which is the address someone has in their shell history.
    pub identity: Option<Identity>,
}

/// The uuid and MAC an existing domain already has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub uuid: String,
    pub mac: Option<String>,
}

impl DomainSpec {
    /// Sensible defaults for a dogfood VM of a composed image.
    pub fn new(name: impl Into<String>, disk: impl Into<PathBuf>) -> DomainSpec {
        DomainSpec {
            name: name.into(),
            disk: disk.into(),
            seed_iso: None,
            memory_mib: 2048,
            vcpus: 2,
            loader: PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE_4M.qcow2"),
            nvram_template: PathBuf::from("/usr/share/edk2/ovmf/OVMF_VARS_4M.qcow2"),
            network: "default".to_string(),
            identity: None,
        }
    }
}

/// Render `spec` as a libvirt domain document.
///
/// A fresh domain carries no `<uuid>` and no MAC: libvirt allocates both at
/// define time, and pinning them in a descriptor would make two VMs from it
/// collide. `spec.identity` carries them back in when redefining one that
/// already exists.
pub fn domain_xml(spec: &DomainSpec) -> String {
    let DomainSpec {
        name,
        disk,
        seed_iso,
        memory_mib,
        vcpus,
        loader,
        nvram_template,
        network,
        identity,
    } = spec;
    let mem_kib = u64::from(*memory_mib) * 1024;
    let disk = disk.display();
    let loader = loader.display();
    let nvram_template = nvram_template.display();

    // The seed rides the SATA controller as a CD-ROM rather than virtio: the
    // guest finds it by filesystem label before udev has loaded anything, and
    // the kernel pins CDROM/BLK_DEV_SR builtin for exactly that path.
    let seed = seed_iso
        .as_ref()
        .map(|iso| {
            format!(
                "\n    <disk type='file' device='cdrom'>\n\
                 \x20     <driver name='qemu' type='raw'/>\n\
                 \x20     <source file='{}'/>\n\
                 \x20     <target dev='sda' bus='sata'/>\n\
                 \x20     <readonly/>\n\
                 \x20   </disk>",
                iso.display()
            )
        })
        .unwrap_or_default();

    let uuid = identity
        .as_ref()
        .map(|i| format!("\n  <uuid>{}</uuid>", i.uuid))
        .unwrap_or_default();
    let mac = identity
        .as_ref()
        .and_then(|i| i.mac.as_ref())
        .map(|m| format!("\n      <mac address='{m}'/>"))
        .unwrap_or_default();

    format!(
        "<domain type='kvm'>\n\
         \x20 <name>{name}</name>{uuid}\n\
         \x20 <memory unit='KiB'>{mem_kib}</memory>\n\
         \x20 <vcpu placement='static'>{vcpus}</vcpu>\n\
         \x20 <os firmware='efi'>\n\
         \x20   <type arch='x86_64' machine='q35'>hvm</type>\n\
         \x20   <firmware>\n\
         \x20     <feature enabled='no' name='enrolled-keys'/>\n\
         \x20     <feature enabled='no' name='secure-boot'/>\n\
         \x20   </firmware>\n\
         \x20   <loader readonly='yes' type='pflash' format='qcow2'>{loader}</loader>\n\
         \x20   <nvram template='{nvram_template}' templateFormat='qcow2' format='qcow2'/>\n\
         \x20   <boot dev='hd'/>\n\
         \x20 </os>\n\
         \x20 <features>\n\
         \x20   <acpi/>\n\
         \x20   <apic/>\n\
         \x20 </features>\n\
         \x20 <cpu mode='host-passthrough' check='none' migratable='on'/>\n\
         \x20 <clock offset='utc'/>\n\
         \x20 <on_poweroff>destroy</on_poweroff>\n\
         \x20 <on_reboot>restart</on_reboot>\n\
         \x20 <on_crash>destroy</on_crash>\n\
         \x20 <devices>\n\
         \x20   <disk type='file' device='disk'>\n\
         \x20     <driver name='qemu' type='qcow2' cache='writeback'/>\n\
         \x20     <source file='{disk}'/>\n\
         \x20     <target dev='vda' bus='virtio'/>\n\
         \x20   </disk>{seed}\n\
         \x20   <controller type='sata' index='0'/>\n\
         \x20   <interface type='network'>{mac}\n\
         \x20     <source network='{network}'/>\n\
         \x20     <model type='virtio'/>\n\
         \x20   </interface>\n\
         \x20   <serial type='pty'>\n\
         \x20     <target type='isa-serial' port='0'>\n\
         \x20       <model name='isa-serial'/>\n\
         \x20     </target>\n\
         \x20   </serial>\n\
         \x20   <console type='pty'>\n\
         \x20     <target type='serial' port='0'/>\n\
         \x20   </console>\n\
         \x20   <input type='keyboard' bus='ps2'/>\n\
         \x20   <input type='mouse' bus='ps2'/>\n\
         \x20   <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'>\n\
         \x20     <listen type='address' address='127.0.0.1'/>\n\
         \x20   </graphics>\n\
         \x20   <video>\n\
         \x20     <model type='vga' vram='16384' heads='1' primary='yes'/>\n\
         \x20   </video>\n\
         \x20   <memballoon model='virtio'/>\n\
         \x20   <rng model='virtio'>\n\
         \x20     <backend model='random'>/dev/urandom</backend>\n\
         \x20   </rng>\n\
         \x20 </devices>\n\
         </domain>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> DomainSpec {
        DomainSpec::new("urlinux-cloud", "/var/tmp/urlinux-vm/urlinux-cloud/disk.qcow2")
    }

    #[test]
    fn carries_both_consoles() {
        let xml = domain_xml(&spec());
        // The serial port, for the boot report and the getty.
        assert!(xml.contains("<serial type='pty'>"), "{xml}");
        assert!(xml.contains("<console type='pty'>"), "{xml}");
        // The graphical one, for the firmware and the sd-boot menu.
        assert!(xml.contains("<graphics type='vnc'"), "{xml}");
        assert!(xml.contains("<model type='vga'"), "{xml}");
    }

    /// Not a style point: SeaBIOS cannot load systemd-boot, so a domain
    /// without a pflash loader boots to "no bootable option".
    #[test]
    fn boots_uefi_with_a_private_nvram() {
        let xml = domain_xml(&spec());
        assert!(xml.contains("<os firmware='efi'>"), "{xml}");
        assert!(xml.contains("type='pflash'"), "{xml}");
        assert!(xml.contains("OVMF_CODE_4M.qcow2"), "{xml}");
        // No path on the nvram element: libvirt derives a per-domain one from
        // the template, so two domains cannot share a variable store.
        assert!(xml.contains("<nvram template="), "{xml}");
    }

    #[test]
    fn the_seed_is_a_read_only_cdrom_on_sata() {
        let mut s = spec();
        s.seed_iso = Some(PathBuf::from("/var/tmp/urlinux-vm/urlinux-cloud/seed.iso"));
        let xml = domain_xml(&s);
        assert!(xml.contains("device='cdrom'"), "{xml}");
        assert!(xml.contains("bus='sata'"), "{xml}");
        assert!(xml.contains("<readonly/>"), "{xml}");
        assert!(xml.contains("seed.iso"), "{xml}");
    }

    #[test]
    fn no_cdrom_element_without_a_seed() {
        let xml = domain_xml(&spec());
        assert!(!xml.contains("device='cdrom'"), "{xml}");
    }

    /// libvirt allocates both at define time. Pinning them would make a second
    /// VM from the same descriptor collide with the first.
    #[test]
    fn no_uuid_and_no_mac_are_pinned_for_a_new_domain() {
        let xml = domain_xml(&spec());
        assert!(!xml.contains("<uuid>"), "{xml}");
        assert!(!xml.contains("<mac "), "{xml}");
    }

    /// Redefining is the other half: `virsh define` refuses a name it already
    /// knows under a different uuid, and a regenerated MAC moves the guest to a
    /// new DHCP lease.
    #[test]
    fn a_redefine_keeps_the_identity_libvirt_already_allocated() {
        let mut s = spec();
        s.identity = Some(Identity {
            uuid: "2516b75c-eb23-41df-bd4f-c95d0893ce29".to_string(),
            mac: Some("52:54:00:46:59:d4".to_string()),
        });
        let xml = domain_xml(&s);
        assert!(xml.contains("<uuid>2516b75c-eb23-41df-bd4f-c95d0893ce29</uuid>"), "{xml}");
        assert!(xml.contains("<mac address='52:54:00:46:59:d4'/>"), "{xml}");
        // Inside the interface, not floating loose in devices.
        let iface = xml.find("<interface").unwrap();
        let mac = xml.find("<mac address=").unwrap();
        let close = xml.find("</interface>").unwrap();
        assert!(iface < mac && mac < close, "{xml}");
    }

    /// A domain whose MAC could not be read still gets its uuid: the uuid is
    /// what define refuses without, so a partial identity is better than none.
    #[test]
    fn a_redefine_without_a_mac_still_carries_the_uuid() {
        let mut s = spec();
        s.identity = Some(Identity {
            uuid: "2516b75c-eb23-41df-bd4f-c95d0893ce29".to_string(),
            mac: None,
        });
        let xml = domain_xml(&s);
        assert!(xml.contains("<uuid>"), "{xml}");
        assert!(!xml.contains("<mac "), "{xml}");
    }

    #[test]
    fn memory_is_rendered_in_kib() {
        let mut s = spec();
        s.memory_mib = 4096;
        assert!(domain_xml(&s).contains("<memory unit='KiB'>4194304</memory>"));
    }

    #[test]
    fn the_disk_is_the_instance_copy_not_the_composed_artifact() {
        let xml = domain_xml(&spec());
        assert!(xml.contains("/var/tmp/urlinux-vm/urlinux-cloud/disk.qcow2"), "{xml}");
        assert!(xml.contains("bus='virtio'"), "{xml}");
    }
}
