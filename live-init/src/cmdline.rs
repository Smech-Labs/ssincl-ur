//! Parsing the kernel command line into what the init needs from it.

/// What `/proc/cmdline` asks this init to do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Params {
    /// `root=PARTUUID=<guid>`: the read-only lower. Required.
    pub root_partuuid: Option<String>,
    /// `rootfstype=`, defaulted to `erofs` by [`Params::root_fstype`].
    pub root_fstype: Option<String>,
    /// `ur.persist=PARTUUID=<guid>`: the writable upper. Absent means the
    /// overlay's upper is a tmpfs and nothing survives a reboot.
    pub persist_partuuid: Option<String>,
    pub persist_fstype: Option<String>,
    /// `ur.volatile`: ignore the persistence partition even when one is named.
    /// The escape hatch for a stick whose upper has gone bad -- the image
    /// still boots, forgetfully, instead of not at all.
    pub volatile: bool,
    /// `ur.rootwait=<secs>`: how long to wait for the partitions to appear.
    pub rootwait_secs: Option<u64>,
}

/// Seconds to wait for a named partition before giving up.
///
/// USB enumeration is asynchronous and can take seconds on a cold port; the
/// bare-kernel path spells the same need `rootwait`. Long enough that a slow
/// hub is not mistaken for a missing stick, short enough that a genuinely
/// absent partition does not look like a hang.
pub const DEFAULT_ROOTWAIT_SECS: u64 = 30;

/// The filesystem the lower is mounted with when the cmdline is silent.
pub const DEFAULT_ROOT_FSTYPE: &str = "erofs";

/// The filesystem the persistence partition is mounted with when the cmdline
/// is silent.
pub const DEFAULT_PERSIST_FSTYPE: &str = "ext4";

impl Params {
    pub fn root_fstype(&self) -> &str {
        self.root_fstype.as_deref().unwrap_or(DEFAULT_ROOT_FSTYPE)
    }

    pub fn persist_fstype(&self) -> &str {
        self.persist_fstype
            .as_deref()
            .unwrap_or(DEFAULT_PERSIST_FSTYPE)
    }

    pub fn rootwait(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.rootwait_secs.unwrap_or(DEFAULT_ROOTWAIT_SECS))
    }

    /// Whether the persistence partition should be used at all.
    pub fn wants_persistence(&self) -> bool {
        !self.volatile && self.persist_partuuid.is_some()
    }
}

/// Parse a kernel command line.
///
/// Unknown words are ignored rather than refused: the cmdline is shared with
/// the kernel and with systemd, and most of what is on it is addressed to
/// neither this init nor anything it can validate.
pub fn parse(cmdline: &str) -> Params {
    let mut p = Params::default();
    for word in cmdline.split_ascii_whitespace() {
        let (key, value) = match word.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (word, None),
        };
        match (key, value) {
            ("root", Some(v)) => p.root_partuuid = partuuid_of(v),
            ("rootfstype", Some(v)) => p.root_fstype = Some(v.to_string()),
            ("ur.persist", Some(v)) => p.persist_partuuid = partuuid_of(v),
            ("ur.persist.fstype", Some(v)) => p.persist_fstype = Some(v.to_string()),
            ("ur.rootwait", Some(v)) => p.rootwait_secs = v.parse().ok(),
            ("ur.volatile", _) => p.volatile = true,
            _ => {}
        }
    }
    p
}

/// Accept only `PARTUUID=<guid>`.
///
/// `LABEL=` and a bare `/dev/sdaN` are deliberately not honoured. A label
/// needs a filesystem probe this init does not carry, and a kernel device
/// name is not stable across the USB enumeration order that made an
/// initramfs necessary in the first place -- accepting either would produce
/// an image that boots on the machine it was tested on and not the next one.
fn partuuid_of(value: &str) -> Option<String> {
    value
        .strip_prefix("PARTUUID=")
        .map(|g| g.trim().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID: &str = "55524c49-4e55-4d00-0000-000000000002";

    #[test]
    fn the_root_partuuid_is_taken_and_lowercased() {
        let p = parse(&format!("root=PARTUUID={} rw", GUID.to_ascii_uppercase()));
        assert_eq!(p.root_partuuid.as_deref(), Some(GUID));
    }

    #[test]
    fn a_label_root_is_refused_rather_than_guessed_at() {
        let p = parse("root=LABEL=ur-root rw");
        assert_eq!(p.root_partuuid, None);
    }

    #[test]
    fn a_device_name_root_is_refused() {
        let p = parse("root=/dev/sda3 rw");
        assert_eq!(p.root_partuuid, None);
    }

    #[test]
    fn the_defaults_are_erofs_lower_and_ext4_upper() {
        let p = parse("root=PARTUUID=x");
        assert_eq!(p.root_fstype(), "erofs");
        assert_eq!(p.persist_fstype(), "ext4");
        assert_eq!(p.rootwait(), std::time::Duration::from_secs(30));
    }

    #[test]
    fn an_explicit_fstype_overrides_the_default() {
        let p = parse("root=PARTUUID=x rootfstype=squashfs ur.persist.fstype=f2fs");
        assert_eq!(p.root_fstype(), "squashfs");
        assert_eq!(p.persist_fstype(), "f2fs");
    }

    #[test]
    fn volatile_suppresses_a_named_persistence_partition() {
        let p = parse(&format!("root=PARTUUID={GUID} ur.persist=PARTUUID={GUID} ur.volatile"));
        assert!(p.persist_partuuid.is_some());
        assert!(!p.wants_persistence());
    }

    #[test]
    fn persistence_needs_a_partition_to_have_been_named() {
        assert!(!parse("root=PARTUUID=x").wants_persistence());
        assert!(parse("root=PARTUUID=x ur.persist=PARTUUID=y").wants_persistence());
    }

    /// The cmdline this init sees also carries the kernel's and systemd's
    /// words. Tripping over one of those would strand the boot.
    #[test]
    fn foreign_words_are_ignored() {
        let p = parse(
            "BOOT_IMAGE=/vmlinuz root=PARTUUID=abc rw rootwait console=ttyS0,115200 \
             console=tty0 audit=0 systemd.firstboot=off quiet splash",
        );
        assert_eq!(p.root_partuuid.as_deref(), Some("abc"));
        assert!(!p.volatile);
    }

    #[test]
    fn an_unparseable_rootwait_falls_back_to_the_default() {
        let p = parse("root=PARTUUID=x ur.rootwait=soon");
        assert_eq!(p.rootwait(), std::time::Duration::from_secs(30));
    }
}
