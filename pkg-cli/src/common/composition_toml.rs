//! `composition.toml`: a composition described in a file rather than on argv.
//!
//! The schema is `docs/design/images.md`. The point is repeatability -- the
//! same descriptor produces the same composition, reviewed as a file and kept
//! in git, rather than a command line someone has to retype correctly.
//!
//! `[composition].type` carries the backend, so the descriptor is
//! self-describing: `pkg compose --composition=web.toml --output=web.qcow2`
//! needs no subcommand to say what shape it is building.
//!
//! Two rules the parser enforces beyond deserialization, both because getting
//! them wrong is quiet rather than loud:
//!
//! - The backend table must match `[composition].type`. A `type = "disk"` file
//!   carrying only `[oci]` would otherwise compose a disk image with every
//!   default, silently ignoring everything the author wrote.
//! - `[packages].needed` takes no version pins, matching the `--closure` rule:
//!   an artifact is composed from the repo's current set, so a pin can only
//!   restate what is current or name something the current set does not carry.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::cmd::Error;

/// Smallest seed partition compose-disk will format, mirroring
/// `GptLayout::MIN_SEED_BYTES`. Stated here too so a bad descriptor is
/// rejected by the line the author wrote rather than by a byte count from the
/// layout.
const MIN_SEED_MIB: u64 = 4;

/// What the descriptor builds. Mirrors `[composition].type` in images.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Slice,
    Disk,
    Oci,
    Wsl,
    Pkgtar,
    Fhs,
    Pins,
    Squashfs,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Slice => "slice",
            Kind::Disk => "disk",
            Kind::Oci => "oci",
            Kind::Wsl => "wsl",
            Kind::Pkgtar => "pkgtar",
            Kind::Fhs => "fhs",
            Kind::Pins => "pins",
            Kind::Squashfs => "squashfs",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionMeta {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// The product line the artifact is released as, such as `Sandcastle`.
    #[serde(default)]
    pub product: Option<String>,
    /// The organisation that supplies the artifact and authors its SBOMs.
    #[serde(default)]
    pub supplier: Option<String>,
}

impl CompositionMeta {
    pub fn sbom_subject(&self) -> crate::cli::SbomSubject {
        crate::cli::SbomSubject {
            title: self.product.as_ref().map(|p| format!("{p} {}", self.name)),
            release: self.version.clone(),
            supplier: self.supplier.clone(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packages {
    /// Top-level selection, in the `--closure` grammar: a bare name,
    /// `name/subpkg`, or `+set`.
    #[serde(default)]
    pub needed: Vec<String>,
    #[serde(default)]
    pub excluded: Vec<String>,
    /// Subpkg selectors added to every bare name and set member, in the
    /// grammar of pkg.toml's `[install] include_subpkgs`.
    #[serde(default)]
    pub include_subpkgs: Vec<String>,
}

/// `[disk]`. Defaults match compose-disk's, so a minimal descriptor composes
/// the same image the built-in defaults would.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct DiskTable {
    /// Total image size. `0` sizes the image to what it holds, which only the
    /// `erofs` root can honour: a compressed root is whatever size the closure
    /// makes it, so the partition is cut to the filesystem instead of the
    /// filesystem being built to fill the partition. The writable shapes need
    /// a number, since an ext4 has no size of its own to be asked for.
    pub size_mib: u64,
    pub esp_mib: u64,
    pub firmware: String,
    pub bootloader: String,
    /// `ext4`, `xfs` or `btrfs` -- the writable-root shapes. `btrfs` puts `/`
    /// on the `@` subvolume and `/home` on `@home`. `erofs` is the read-only
    /// live shape: a compressed root under an overlay whose upper is the
    /// persistence partition, established by live-init in the initramfs, with
    /// `size_mib = 0` to size the image to the closure.
    pub filesystem_root: String,
    pub overlay_size_mib: u64,
    pub esp_label: String,
    pub root_label: String,
    pub machine_id: Option<String>,
    /// Not optional in practice: these images carry no initramfs, so the root
    /// must be named by PARTUUID -- a bare kernel cannot resolve a label.
    pub cmdline: Option<String>,
    /// Size of the NoCloud seed partition. `0` omits it, which is the default
    /// and leaves every other partition offset unchanged. Must be 0 for a
    /// baked seed.
    pub seed_mib: u64,
    /// `qcow2` (a VM consumes it), `raw` (a physical medium is written from
    /// it byte for byte) or `iso` (a hybrid live medium for providers that
    /// take nothing else). Not cosmetic: any one written where another
    /// belongs produces a file that boots nothing.
    pub format: String,
    /// `none` (the kernel mounts the root unaided, so its storage driver must
    /// be built in) or `dracut` (boot-manager builds a generic initrd with the
    /// image's own dracut, at compose time and on every kernel update). Only
    /// for the writable shapes: the erofs root boots live-init's initramfs.
    pub initrd: String,
    /// `luks2` puts a writable root installed with `--target` inside a LUKS2
    /// volume, its passphrase read from stdin. Absent means unencrypted.
    pub encrypt_root: Option<String>,
}

impl Default for DiskTable {
    fn default() -> Self {
        DiskTable {
            size_mib: 4096,
            esp_mib: 512,
            firmware: "uefi".into(),
            bootloader: "systemd-boot".into(),
            filesystem_root: "ext4".into(),
            overlay_size_mib: 256,
            esp_label: "ESP".into(),
            root_label: "ur-root".into(),
            machine_id: None,
            cmdline: None,
            seed_mib: 0,
            format: "qcow2".into(),
            initrd: "none".into(),
            encrypt_root: None,
        }
    }
}

/// `[guest]`: the per-image identity and policy no package can know.
///
/// Absent means compose the packages and nothing else -- no machine-id, no
/// fstab, no boot menu -- which produces a tree that will not boot itself.
/// That is a legitimate thing to want (a slice, an OCI layer), so it is the
/// default rather than an error.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct GuestTable {
    /// boot-manager's entry token. Pinned so BLS entry names are stable
    /// across rebuilds; a random one breaks reproducibility.
    pub machine_id: Option<String>,
    /// Defaults to a PARTUUID-rooted cmdline. Not a label: these images have
    /// no initramfs and a bare kernel cannot resolve one.
    pub cmdline: Option<String>,
    /// crypt(5) hash. Absent leaves whatever the packages shipped, which for
    /// a locked-root image is the point.
    pub root_password_hash: Option<String>,
    /// Console to autologin root on, e.g. "ttyS0". Absent installs no drop-in.
    pub autologin_console: Option<String>,
    /// User for gdm to log straight in on the graphical console. Absent leaves
    /// gdm's shipped custom.conf alone, which draws a login screen.
    ///
    /// Names an account this table does not create -- the seed does. The two
    /// have to agree, and the descriptor is where they are written down
    /// together.
    pub graphical_autologin: Option<String>,
    pub root_shell: String,
    pub dhcp: bool,
    pub boot_timeout: u32,
    pub boot_extra: u32,
    /// Run the staged boot-manager to write loader.conf and the BLS entries.
    /// Without this the ESP has no menu and firmware finds no boot option.
    pub seed_boot_entries: bool,
}

impl Default for GuestTable {
    fn default() -> Self {
        GuestTable {
            machine_id: None,
            cmdline: None,
            root_password_hash: None,
            autologin_console: None,
            graphical_autologin: None,
            root_shell: "/bin/bash".into(),
            dhcp: true,
            boot_timeout: 2,
            boot_extra: 1,
            seed_boot_entries: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct OciTable {
    pub layer_strategy: String,
    pub labels: BTreeMap<String, String>,
}

/// `[seed]`: the NoCloud documents a disk provisions its account from.
///
/// `nocloud` writes them onto a partition instance-setup re-reads every boot;
/// `baked` has the target's instance-setup write the account into the
/// installed root once. See docs/design/bootable-images.md.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct SeedTable {
    /// `nocloud` or `baked`. `openstack` is the other layout instance-setup
    /// reads, and is refused by name rather than silently substituted.
    pub layout: String,
    /// The nocloud filesystem label, `cidata` when absent. This is the entire
    /// mechanism by which the seed is found, so a correct volume with the
    /// wrong label is invisible. Refused for `baked`, which has no volume.
    pub label: Option<String>,
    /// Directory holding `meta-data`, `user-data` and optionally
    /// `network-config`. Relative paths resolve against the descriptor's own
    /// directory, so a composition and its seed move as a unit.
    pub path: PathBuf,
}

impl Default for SeedTable {
    fn default() -> Self {
        SeedTable {
            layout: "nocloud".into(),
            label: None,
            path: PathBuf::from("seed"),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct SliceTable {
    pub mode: String,
    pub base: Option<String>,
}

/// `[squashfs]`: how the root image is compressed. Every key is optional and
/// an absent table is compose-squashfs's defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct SquashfsTable {
    pub compression: Option<String>,
    pub level: Option<i64>,
    pub block_size_kib: Option<i64>,
}

impl SquashfsTable {
    /// Validated at parse time, so this cannot fail on a loaded descriptor.
    pub fn options(&self) -> compose_squashfs::SquashfsOptions {
        squashfs_options(self.compression.as_deref(), self.level, self.block_size_kib)
            .expect("validated at parse time")
    }
}

/// Which `[squashfs]` key, or which `pkg compose squashfs` flag, was wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquashfsKey {
    Compression,
    Level,
    BlockSizeKib,
}

impl SquashfsKey {
    pub fn table_key(self) -> &'static str {
        match self {
            SquashfsKey::Compression => "[squashfs].compression",
            SquashfsKey::Level => "[squashfs].level",
            SquashfsKey::BlockSizeKib => "[squashfs].block_size_kib",
        }
    }

    pub fn flag(self) -> &'static str {
        match self {
            SquashfsKey::Compression => "--compression",
            SquashfsKey::Level => "--level",
            SquashfsKey::BlockSizeKib => "--block-size-kib",
        }
    }
}

/// The one translation from the descriptor's and the command line's words to
/// compose-squashfs options, so both refuse the same values the same way.
pub fn squashfs_options(
    compression: Option<&str>,
    level: Option<i64>,
    block_size_kib: Option<i64>,
) -> Result<compose_squashfs::SquashfsOptions, (SquashfsKey, String)> {
    use compose_squashfs::Compression as C;
    let name = compression.unwrap_or("gzip");
    let max = match name {
        "gzip" | "lzo" => Some(9),
        "zstd" => Some(22),
        "xz" | "lz4" => None,
        other => {
            return Err((
                SquashfsKey::Compression,
                format!("\"{other}\"; expected gzip, xz, zstd, lz4 or lzo"),
            ));
        }
    };
    let level = match (level, max) {
        (None, _) => None,
        (Some(l), None) => {
            return Err((
                SquashfsKey::Level,
                format!("{l}; {name} takes no compression level"),
            ));
        }
        (Some(l), Some(max)) if !(1..=max).contains(&l) => {
            return Err((SquashfsKey::Level, format!("{l}; {name} takes 1..={max}")));
        }
        (Some(l), Some(_)) => Some(l as u8),
    };
    let compression = match name {
        "gzip" => C::Gzip { level },
        "zstd" => C::Zstd { level },
        "lzo" => C::Lzo { level },
        "xz" => C::Xz,
        _ => C::Lz4,
    };
    let kib = block_size_kib.unwrap_or(128);
    if !(4..=1024).contains(&kib) || !(kib as u64).is_power_of_two() {
        return Err((
            SquashfsKey::BlockSizeKib,
            format!("{kib}; expected a power of two from 4 to 1024"),
        ));
    }
    Ok(compose_squashfs::SquashfsOptions {
        compression,
        block_size: kib as u32 * 1024,
    })
}

/// One repo the composition resolves against.
///
/// Deliberately the same shape as an `/etc/pkg/repos.d` drop-in
/// ([`crate::common::repos::RepoConfig`]): a composition and a running system
/// answer the same question about where packages come from, and two schemas
/// for it would drift.
///
/// Order in the file is chain order, **lowest precedence first** -- `Base`
/// then `Common` -- matching the `consumes` edges baked into a guest's
/// `/etc/pkg/repos.d`. `priority` and `consumes` override that if given.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoEntry {
    pub name: String,
    /// Local repo directory. Mutually exclusive with `url`.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Remote repo base URL. Needs `tuf_root`.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub tuf_root: Option<PathBuf>,
    /// Hex-encoded Ed25519 public key that signs this repo's packages.
    ///
    /// Per repo, because trust is: Base and Common are signed by different
    /// keys here, and a composition spanning both needs each. Either give the
    /// hex directly or point `trust_key_file` at a file holding it.
    #[serde(default)]
    pub trust_key: Option<String>,
    #[serde(default)]
    pub trust_key_file: Option<PathBuf>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub consumes: Vec<String>,
    /// The repo's public URL when `url` is a mirror, as pkg-repos.d(5).
    #[serde(default)]
    pub canonical_url: Option<String>,
    #[serde(default)]
    pub supplier: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionToml {
    #[serde(rename = "composition")]
    pub meta: CompositionMeta,
    #[serde(default)]
    pub packages: Packages,
    #[serde(default)]
    pub disk: Option<DiskTable>,
    #[serde(default)]
    pub oci: Option<OciTable>,
    #[serde(default)]
    pub slice: Option<SliceTable>,
    #[serde(default)]
    pub squashfs: Option<SquashfsTable>,
    #[serde(default)]
    pub guest: Option<GuestTable>,
    #[serde(default)]
    pub seed: Option<SeedTable>,
    /// Where packages come from. Empty means fall back to the command line
    /// (`--repo` / `--repos-dir` / `--repo-url`), so an existing invocation
    /// keeps working and a descriptor can pin its own repos.
    #[serde(default, rename = "repos")]
    pub repos: Vec<RepoSpec>,
}

/// One `repos` entry: a table describing a repo, or the name of a configured
/// one (`repos = ["Dev"]`), which brings every repo it consumes.
#[derive(Debug, Clone)]
pub enum RepoSpec {
    Named(String),
    Entry(RepoEntry),
}

impl<'de> Deserialize<'de> for RepoSpec {
    // By hand, not untagged: an untagged enum would bury "unknown field `prio`"
    // under "did not match any variant".
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match toml::Value::deserialize(d)? {
            toml::Value::String(name) => Ok(RepoSpec::Named(name)),
            other => other.try_into().map(RepoSpec::Entry).map_err(serde::de::Error::custom),
        }
    }
}

/// A descriptor repo resolved to a chain member, and whether its trust comes
/// from walking its root chain because the descriptor named no key for it.
#[derive(Debug, Clone)]
pub struct ResolvedRepo {
    pub config: crate::common::repos::RepoConfig,
    pub walk_chain: bool,
}

impl CompositionToml {
    pub fn load(path: &Path) -> Result<CompositionToml, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text, path)
    }

    pub fn parse(text: &str, path: &Path) -> Result<CompositionToml, Error> {
        let doc: CompositionToml = toml::from_str(text)
            .map_err(|e| Error::InvalidArg(format!("{}: {e}", path.display())))?;
        doc.validate(path)?;
        Ok(doc)
    }

    fn validate(&self, path: &Path) -> Result<(), Error> {
        let where_ = path.display();
        for (key, v) in [("product", &self.meta.product), ("supplier", &self.meta.supplier)] {
            if v.as_ref().is_some_and(|v| v.trim().is_empty()) {
                return Err(Error::InvalidArg(format!("{where_}: [composition].{key} is empty")));
            }
        }

        // The backend table has to match the kind, or everything the author
        // wrote in the wrong table is silently ignored.
        let present: Vec<&str> = [
            self.disk.is_some().then_some("disk"),
            self.oci.is_some().then_some("oci"),
            self.slice.is_some().then_some("slice"),
            self.squashfs.is_some().then_some("squashfs"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let expected = self.meta.kind.as_str();
        for got in &present {
            if *got != expected {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [composition].type is \"{expected}\" but the file carries a [{got}] \
                     table. Exactly one backend table is allowed and it must match the kind, \
                     or everything in [{got}] would be ignored."
                )));
            }
        }

        if let Some(oci) = &self.oci {
            if !matches!(oci.layer_strategy.as_str(), "" | "merged" | "per-slice") {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [oci].layer_strategy = \"{}\"; expected merged or per-slice",
                    oci.layer_strategy
                )));
            }
        }

        if let Some(t) = &self.squashfs {
            squashfs_options(t.compression.as_deref(), t.level, t.block_size_kib).map_err(
                |(key, msg)| Error::InvalidArg(format!("{where_}: {} = {msg}", key.table_key())),
            )?;
        }

        if let Some(slice) = &self.slice {
            if !matches!(slice.mode.as_str(), "" | "base") || slice.base.is_some() {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [slice] mode = \"{}\"{}: additive slices are not \
                     implemented yet, and this would compose a plain base slice",
                    slice.mode,
                    slice.base.as_deref().map(|b| format!(", base = \"{b}\"")).unwrap_or_default()
                )));
            }
        }

        for (i, spec) in self.repos.iter().enumerate() {
            let r = match spec {
                RepoSpec::Entry(r) => r,
                RepoSpec::Named(n) if n.trim().is_empty() => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: repos #{i} is an empty name"
                    )))
                }
                RepoSpec::Named(_) => continue,
            };
            match (&r.path, &r.url) {
                (Some(_), Some(_)) => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [[repos]] #{i} ({}) sets both path and url; pick one",
                        r.name
                    )))
                }
                (None, None) => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [[repos]] #{i} ({}) sets neither path nor url",
                        r.name
                    )))
                }
                (None, Some(_)) if r.tuf_root.is_none() => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [[repos]] #{i} ({}) has url but no tuf_root; a remote repo \
                         needs an out-of-band trust anchor",
                        r.name
                    )))
                }
                (Some(_), None) if r.tuf_root.is_some() => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [[repos]] #{i} ({}) sets tuf_root on a path repo; tuf_root \
                         applies only to url repos, and a path repo is not verified",
                        r.name
                    )))
                }
                _ => {}
            }
            crate::common::repos::check_identity(
                r.url.as_deref(),
                r.canonical_url.as_deref(),
                r.supplier.as_deref(),
            )
            .map_err(|m| Error::InvalidArg(format!("{where_}: [[repos]] #{i} ({}): {m}", r.name)))?;
        }

        if self.packages.needed.is_empty() {
            return Err(Error::InvalidArg(format!(
                "{where_}: [packages].needed is empty; there is nothing to compose"
            )));
        }
        crate::common::reject_version_pins(&self.packages.needed)?;

        if let Some(disk) = &self.disk {
            let iso = disk.format == "iso";
            match disk.filesystem_root.as_str() {
                "ext4" | "xfs" | "btrfs" if iso => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].format = \"iso\" carries a read-only erofs root as a \
                         file on the medium; [disk].filesystem_root = \"{}\" cannot be. Use \
                         \"erofs\".",
                        disk.filesystem_root
                    )));
                }
                "ext4" | "xfs" | "btrfs" => {}
                "erofs" => {}
                other => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].filesystem_root = \"{other}\"; \
                         expected ext4, xfs, btrfs or erofs"
                    )));
                }
            }
            if disk.bootloader != "systemd-boot" {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].bootloader = \"{}\"; only systemd-boot is implemented",
                    disk.bootloader
                )));
            }
            match disk.firmware.as_str() {
                "uefi" => {}
                "hybrid" if iso => {}
                "hybrid" => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].firmware = \"hybrid\" boots BIOS through isolinux, \
                         which only [disk].format = \"iso\" carries"
                    )));
                }
                other => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].firmware = \"{other}\"; only uefi, and hybrid for \
                         an iso, are implemented"
                    )));
                }
            }
            if !matches!(disk.format.as_str(), "qcow2" | "raw" | "iso") {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].format = \"{}\"; expected qcow2, raw or iso",
                    disk.format
                )));
            }
            match disk.initrd.as_str() {
                "none" => {}
                "dracut" if iso || disk.filesystem_root == "erofs" => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].initrd = \"dracut\" is for a writable root; the \
                         erofs root boots live-init's initramfs, which is what assembles it"
                    )));
                }
                // Only [guest] writes boot-manager's config; without it the
                // setting would be dropped without a word.
                "dracut" if self.guest.is_none() => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].initrd = \"dracut\" needs a [guest] table, which is \
                         what configures boot-manager to build it"
                    )));
                }
                "dracut" => {}
                other => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].initrd = \"{other}\"; expected none or dracut"
                    )));
                }
            }
            match disk.encrypt_root.as_deref() {
                None => {}
                Some("luks2") if iso || disk.filesystem_root == "erofs" => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].encrypt_root is for a writable root installed onto a \
                         device; a read-only erofs root has nothing to protect and no key to ask"
                    )));
                }
                Some("luks2") if disk.initrd != "dracut" => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].encrypt_root = \"luks2\" is unlocked in the initrd, \
                         and the kernel cannot open it unaided; set [disk].initrd = \"dracut\""
                    )));
                }
                Some("luks2") => {}
                Some(other) => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].encrypt_root = \"{other}\"; expected luks2"
                    )));
                }
            }
            for (key, mib) in [
                ("size_mib", disk.size_mib),
                ("esp_mib", disk.esp_mib),
                ("overlay_size_mib", disk.overlay_size_mib),
                ("seed_mib", disk.seed_mib),
            ] {
                if mib.checked_mul(1 << 20).is_none() {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].{key} = {mib} is too large"
                    )));
                }
            }
            if iso && (disk.seed_mib != 0 || self.seed.is_some()) {
                return Err(Error::InvalidArg(format!(
                    "{where_}: an iso has nowhere to carry a seed; drop [seed] and \
                     [disk].seed_mib and attach the seed as a second ISO labelled cidata"
                )));
            }
            // The ESP floor is a property of FAT32 rather than of demand, and
            // compose-disk enforces it when it cuts the layout -- by which
            // time a closure has been installed and several minutes spent.
            // Same reasoning as the seed floor below: name the line the author
            // wrote, while they are still looking at it.
            if !iso {
                let min = compose_disk::min_esp_bytes() / (1024 * 1024);
                if disk.esp_mib < min {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].esp_mib = {} is under the {min} MiB a FAT32 needs. \
                         The FAT type is derived from the cluster count, not declared, so a \
                         smaller volume is a FAT16 whatever its BPB says -- Linux mounts it \
                         and firmware refuses it, which surfaces as a machine that will not \
                         boot rather than as a bad filesystem.",
                        disk.esp_mib
                    )));
                }
            }
            // An ISO is sized to its tree and reads neither setting, so this
            // pair is only about a disk image.
            if !iso && disk.size_mib == 0 && disk.filesystem_root != "erofs" {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].size_mib = 0 sizes the image to what it holds, which \
                     needs a root filesystem that has a size of its own. \
                     [disk].filesystem_root = \"{}\" is built to fill the partition it is \
                     given, so it has to be told how big that is.",
                    disk.filesystem_root
                )));
            }
            // Caught here rather than at assembly, where the layout error names
            // bytes and not the line the author wrote.
            if disk.seed_mib != 0 && disk.seed_mib < MIN_SEED_MIB {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].seed_mib = {} is under the {MIN_SEED_MIB} MiB minimum \
                     (below that a FAT16 cannot reach the 4085 clusters that make it one). \
                     Use 0 to omit the seed partition entirely.",
                    disk.seed_mib
                )));
            }
        }

        let seed_mib = self.disk.as_ref().map_or(0, |d| d.seed_mib);
        match &self.seed {
            None if seed_mib != 0 => {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].seed_mib = {seed_mib} reserves a seed partition but there \
                     is no [seed] table saying what to put on it."
                )));
            }
            None => {}
            Some(seed) => match seed.layout.as_str() {
                // A seed the image has nowhere to put is the quiet failure this
                // pair invites: the documents are read, the partition is never
                // written, and the stick boots with no account on it.
                "nocloud" if seed_mib == 0 => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [seed] layout = \"nocloud\" but [disk].seed_mib is 0, so \
                         there is no partition to write it to. Set seed_mib, use layout = \
                         \"baked\" for a device install, or drop [seed]."
                    )));
                }
                "nocloud" => {
                    if seed.label.as_deref() == Some("") {
                        return Err(Error::InvalidArg(format!(
                            "{where_}: [seed].label is empty. The label is the entire mechanism \
                             by which instance-setup finds the seed; without one the partition \
                             is invisible to it."
                        )));
                    }
                }
                "baked" if seed_mib != 0 => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [seed] layout = \"baked\" writes the account into the \
                         installed root and has no partition, but [disk].seed_mib = {seed_mib} \
                         reserves one. Set seed_mib = 0 (or drop it), or use layout = \
                         \"nocloud\"."
                    )));
                }
                "baked" => {
                    if let Some(label) = &seed.label {
                        return Err(Error::InvalidArg(format!(
                            "{where_}: [seed].label = \"{label}\" names a seed volume, and \
                             layout = \"baked\" has none. Drop the label."
                        )));
                    }
                }
                other => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [seed].layout = \"{other}\"; expected nocloud or baked \
                         (instance-setup also reads openstack config drives, but compose-disk \
                         writes only the NoCloud document set)"
                    )));
                }
            },
        }

        Ok(())
    }

    /// The repos this composition names, as `/etc/pkg/repos.d`-shaped configs.
    ///
    /// Relative `path`s resolve against the descriptor's own directory, so a
    /// composition plus its repos can move as a unit. Chain order is file
    /// order, lowest precedence first, expressed as descending `priority`
    /// unless the entry states one.
    ///
    /// A named entry is taken from `configured` (the `--repos-dir` set) with
    /// every repo it consumes, transitively, keeping their own priorities. A
    /// table entry of the same name wins over an expansion.
    pub fn resolve_repos(
        &self,
        descriptor: &Path,
        configured: &[crate::common::repos::RepoConfig],
        repos_dir: &Path,
    ) -> Result<Vec<ResolvedRepo>, Error> {
        let dir = descriptor.parent().unwrap_or(Path::new("."));
        let mut out: Vec<ResolvedRepo> = Vec::new();
        let mut queue: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
        for (i, spec) in self.repos.iter().enumerate() {
            let r = match spec {
                RepoSpec::Named(n) => {
                    queue.push_back(n.as_str());
                    continue;
                }
                RepoSpec::Entry(r) => r,
            };
            out.push(ResolvedRepo {
                config: crate::common::repos::RepoConfig {
                    name: r.name.clone(),
                    url: r.url.clone(),
                    tuf_root: r.tuf_root.as_ref().map(|p| resolve_rel(dir, p)),
                    path: r.path.as_ref().map(|p| resolve_rel(dir, p)),
                    // repos::order sorts by priority DESCENDING, so a later entry
                    // needs a higher number to outrank an earlier one. Common
                    // shadows Base, matching the chain convention that a list is
                    // written lowest-precedence first.
                    priority: r.priority.unwrap_or(i as i64),
                    enabled: true,
                    consumes: r.consumes.clone(),
                    stream: None,
                    provenance_only: false,
                    canonical_url: r.canonical_url.clone(),
                    supplier: r.supplier.clone(),
                },
                walk_chain: r.trust_key.is_none() && r.trust_key_file.is_none(),
            });
        }
        while let Some(name) = queue.pop_front() {
            if out.iter().any(|r| r.config.name == name) {
                continue;
            }
            let cfg = configured.iter().find(|c| c.name == name).ok_or_else(|| {
                Error::InvalidArg(format!(
                    "{}: repos names {name:?}, which is not configured in {}",
                    descriptor.display(),
                    repos_dir.display()
                ))
            })?;
            queue.extend(cfg.consumes.iter().map(String::as_str));
            out.push(ResolvedRepo { config: cfg.clone(), walk_chain: true });
        }
        Ok(out)
    }

    /// Every trust key the descriptor's repos name, hex-encoded.
    ///
    /// Relative `trust_key_file` paths resolve against the descriptor, as
    /// repo paths do, so a composition and its keys move together.
    pub fn trust_keys(&self, descriptor: &Path) -> Result<Vec<String>, Error> {
        let dir = descriptor.parent().unwrap_or(Path::new("."));
        let mut out = Vec::new();
        for r in self.repos.iter().filter_map(|s| match s {
            RepoSpec::Entry(r) => Some(r),
            RepoSpec::Named(_) => None,
        }) {
            if let Some(hex) = &r.trust_key {
                out.push(hex.trim().to_string());
            }
            if let Some(file) = &r.trust_key_file {
                out.extend(crate::common::signers::read_key_file(&resolve_rel(dir, file))?);
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Where the `[seed]` documents live, resolved against the descriptor's
    /// own directory so a composition and its seed move as a unit.
    ///
    /// `None` when the file declares no seed. The directory is checked for
    /// existence here rather than at write time: a seed path that is simply
    /// mistyped would otherwise produce an image with an empty seed partition
    /// and no account on it, which only shows up at the login screen.
    pub fn seed_dir(&self, descriptor: &Path) -> Result<Option<PathBuf>, Error> {
        let Some(seed) = &self.seed else {
            return Ok(None);
        };
        let dir = descriptor.parent().unwrap_or(Path::new("."));
        let resolved = resolve_rel(dir, &seed.path);
        if !resolved.is_dir() {
            return Err(Error::InvalidArg(format!(
                "{}: [seed].path = \"{}\" resolves to {}, which is not a directory",
                descriptor.display(),
                seed.path.display(),
                resolved.display()
            )));
        }
        Ok(Some(resolved))
    }

    /// Whether the seed is written into the installed root rather than onto a
    /// partition.
    pub fn is_baked(&self) -> bool {
        self.seed.as_ref().is_some_and(|s| s.layout == "baked")
    }

    /// The `[disk]` table, defaulted when the file omits it.
    pub fn disk_or_default(&self) -> DiskTable {
        self.disk.clone().unwrap_or_default()
    }

    pub fn squashfs_options(&self) -> compose_squashfs::SquashfsOptions {
        self.squashfs
            .as_ref()
            .map(SquashfsTable::options)
            .unwrap_or_default()
    }
}

fn resolve_rel(dir: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        dir.join(p)
    }
}

/// Where an unqualified `--output` lands for a composition, when the caller
/// gives none: `<image name>.<ext>` beside the descriptor.
pub fn default_output(path: &Path, name: &str, ext: &str) -> PathBuf {
    let dir = path.parent().unwrap_or(Path::new("."));
    dir.join(format!("{name}.{ext}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<CompositionToml, Error> {
        CompositionToml::parse(s, Path::new("test.toml"))
    }

    fn configs(d: &CompositionToml, descriptor: &str) -> Vec<crate::common::repos::RepoConfig> {
        d.resolve_repos(Path::new(descriptor), &[], Path::new("/etc/pkg/repos.d"))
            .expect("resolve")
            .into_iter()
            .map(|r| r.config)
            .collect()
    }

    fn configured(name: &str, consumes: &[&str]) -> crate::common::repos::RepoConfig {
        crate::common::repos::RepoConfig {
            name: name.into(),
            url: None,
            tuf_root: None,
            path: Some(PathBuf::from(format!("/repos/{name}"))),
            priority: 0,
            enabled: true,
            consumes: consumes.iter().map(|s| s.to_string()).collect(),
            stream: None,
            provenance_only: false,
            canonical_url: None,
            supplier: None,
        }
    }

    const NAMED: &str = "repos = [\"Dev\"]\n[composition]\nname = \"x\"\ntype = \"oci\"\n\
                         [packages]\nneeded = [\"hello\"]\n";

    #[test]
    fn a_named_repo_brings_everything_it_consumes_and_walks_their_chains() {
        let d = parse(NAMED).expect("parse");
        let set = [
            configured("Base", &[]),
            configured("Common", &["Base"]),
            configured("Dev", &["Common"]),
            configured("Other", &[]),
        ];
        let got = d.resolve_repos(Path::new("/c/c.toml"), &set, Path::new("/d")).unwrap();
        let names: Vec<&str> = got.iter().map(|r| r.config.name.as_str()).collect();
        assert_eq!(names, ["Dev", "Common", "Base"]);
        assert!(got.iter().all(|r| r.walk_chain));
        assert_eq!(got[0].config.path.as_deref(), Some(Path::new("/repos/Dev")));
        assert!(d.trust_keys(Path::new("/c/c.toml")).unwrap().is_empty());
    }

    #[test]
    fn a_name_that_is_not_configured_is_refused_naming_the_dir() {
        let d = parse(NAMED).expect("parse");
        let set = [configured("Dev", &["Gone"])];
        let e = d.resolve_repos(Path::new("/c/c.toml"), &set, Path::new("/r.d")).unwrap_err();
        let e = e.to_string();
        assert!(e.contains("\"Gone\"") && e.contains("/r.d"), "{e}");
        let e = d.resolve_repos(Path::new("/c/c.toml"), &[], Path::new("/r.d")).unwrap_err();
        assert!(e.to_string().contains("\"Dev\""), "{e}");
    }

    #[test]
    fn names_and_tables_mix_and_a_table_wins_over_an_expansion() {
        let text = "repos = [\"Dev\", { name = \"Common\", path = \"/mine\", trust_key = \"cc\" }]\n\
                    [composition]\nname = \"x\"\ntype = \"oci\"\n[packages]\nneeded = [\"h\"]\n";
        let d = parse(text).expect("parse");
        let set = [configured("Common", &[]), configured("Dev", &["Common"])];
        let got = d.resolve_repos(Path::new("/c/c.toml"), &set, Path::new("/d")).unwrap();
        let common = got.iter().find(|r| r.config.name == "Common").unwrap();
        assert_eq!(common.config.path.as_deref(), Some(Path::new("/mine")));
        assert!(!common.walk_chain, "an explicit key replaces the walk");
        assert!(got.iter().find(|r| r.config.name == "Dev").unwrap().walk_chain);
        assert_eq!(got.len(), 2);
        assert_eq!(d.trust_keys(Path::new("/c/c.toml")).unwrap(), ["cc"]);
    }

    #[test]
    fn an_empty_name_or_a_misspelled_table_key_is_refused() {
        let e = parse(&NAMED.replace("[\"Dev\"]", "[\" \"]")).unwrap_err().to_string();
        assert!(e.contains("empty name"), "{e}");
        let e = parse(&NAMED.replace("[\"Dev\"]", "[{ name = \"D\", path = \"/d\", prio = 1 }]"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("prio"), "{e}");
    }

    #[test]
    fn a_keyless_table_walks_its_chain() {
        let text = "[composition]\nname = \"x\"\ntype = \"oci\"\n[[repos]]\nname = \"R\"\npath = \"/r\"\n\
                    [packages]\nneeded = [\"h\"]\n";
        let d = parse(text).expect("parse");
        let got = d.resolve_repos(Path::new("/c/c.toml"), &[], Path::new("/d")).unwrap();
        assert!(got[0].walk_chain);
    }

    const MINIMAL: &str = r#"
[composition]
name = "cloud-base"
type = "disk"
[packages]
needed = ["+sys", "openssh/server"]
"#;

    #[test]
    fn a_misspelled_key_is_refused_in_every_table() {
        let base = "[composition]\nname = \"t\"\ntype = \"disk\"\n[packages]\nneeded = [\"x\"]\n";
        for (extra, key) in [
            ("[disk]\nsizemib = 1\n", "sizemib"),
            ("[guest]\nhostnme = \"h\"\n", "hostnme"),
            ("[seed]\npth = \"s\"\n", "pth"),
            ("[[repos]]\nname = \"R\"\npath = \"/r\"\nprio = 1\n", "prio"),
            ("[slice]\nmod = \"base\"\n", "mod"),
            ("[oci]\nlayers = \"merged\"\n", "layers"),
            ("[frobnicate]\nx = 1\n", "frobnicate"),
        ] {
            let e = parse(&format!("{base}{extra}")).unwrap_err().to_string();
            assert!(e.contains(key) && e.contains("unknown field"), "{key}: {e}");
        }
        let e = parse("[composition]\nname = \"t\"\ntype = \"disk\"\nverison = \"1\"\n[packages]\nneeded = [\"x\"]\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("verison"), "{e}");
        let e = parse("[composition]\nname = \"t\"\ntype = \"disk\"\n[packages]\nneded = [\"x\"]\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("neded"), "{e}");
    }

    #[test]
    fn a_path_repo_with_a_trust_anchor_is_refused() {
        let e = parse(
            "[composition]\nname = \"t\"\ntype = \"slice\"\n[packages]\nneeded = [\"x\"]\n\
             [[repos]]\nname = \"M\"\npath = \"/mnt/m\"\ntuf_root = \"/t\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("sets tuf_root on a path repo"), "{e}");
    }

    #[test]
    fn an_unknown_oci_layer_strategy_is_refused() {
        let oci = |strategy: &str| {
            parse(&format!(
                "[composition]\nname = \"t\"\ntype = \"oci\"\n\
                 [packages]\nneeded = [\"+sys\"]\n[oci]\nlayer_strategy = \"{strategy}\""
            ))
        };
        let e = oci("per-layer").unwrap_err().to_string();
        assert!(e.contains("[oci].layer_strategy = \"per-layer\""), "{e}");
        for ok in ["", "merged", "per-slice"] {
            oci(ok).expect(ok);
        }
    }

    #[test]
    fn an_additive_slice_is_refused_until_it_is_implemented() {
        let slice = |table: &str| {
            parse(&format!(
                "[composition]\nname = \"t\"\ntype = \"slice\"\n\
                 [packages]\nneeded = [\"+sys\"]\n[slice]\n{table}"
            ))
        };
        let e = slice("mode = \"additive\"\nbase = \"os-base@2026.05\"").unwrap_err().to_string();
        assert!(e.contains("[slice]") && e.contains("additive"), "{e}");
        assert!(slice("base = \"os-base@2026.05\"").is_err());
        slice("mode = \"base\"").expect("base");
        slice("").expect("empty");
    }

    fn with_disk(extra_disk: &str, seed: &str) -> Result<CompositionToml, Error> {
        parse(&format!(
            "[composition]\nname = \"t\"\ntype = \"disk\"\n\
             [packages]\nneeded = [\"+sys\"]\n\
             [disk]\n{extra_disk}\n{seed}"
        ))
    }

    #[test]
    fn disk_initrd_defaults_to_none() {
        assert_eq!(parse(MINIMAL).expect("parse").disk_or_default().initrd, "none");
        assert_eq!(with_disk("", "").expect("parse").disk_or_default().initrd, "none");
    }

    #[test]
    fn disk_initrd_accepts_none_and_dracut() {
        let d = with_disk("initrd = \"none\"", "").expect("none");
        assert_eq!(d.disk_or_default().initrd, "none");
        for fs in ["ext4", "xfs", "btrfs"] {
            let d = with_disk(&format!("filesystem_root = \"{fs}\"\ninitrd = \"dracut\""), "[guest]")
                .expect(fs);
            assert_eq!(d.disk_or_default().initrd, "dracut");
        }
    }

    #[test]
    fn an_unknown_disk_initrd_is_refused_by_name() {
        let msg = with_disk("initrd = \"mkinitcpio\"", "[guest]").expect_err("bogus").to_string();
        assert!(msg.contains("[disk].initrd = \"mkinitcpio\""), "{msg}");
        assert!(msg.contains("none or dracut"), "{msg}");
    }

    /// The erofs root is assembled by live-init's initramfs; a dracut initrd
    /// in its place would not, and the ISO carries the same root.
    #[test]
    fn dracut_on_a_read_only_root_is_refused() {
        let msg = with_disk(
            "filesystem_root = \"erofs\"\nsize_mib = 0\ninitrd = \"dracut\"",
            "[guest]",
        )
        .expect_err("erofs")
        .to_string();
        assert!(msg.contains("writable root"), "{msg}");
        let msg = with_disk(
            "format = \"iso\"\nfilesystem_root = \"erofs\"\ninitrd = \"dracut\"",
            "[guest]",
        )
        .expect_err("iso")
        .to_string();
        assert!(msg.contains("writable root"), "{msg}");
    }

    /// Only [guest] writes boot-manager's config, so without it the setting
    /// would be silently dropped.
    #[test]
    fn encrypt_root_takes_luks2_on_a_writable_root_booted_through_dracut() {
        assert_eq!(with_disk("", "").expect("parse").disk_or_default().encrypt_root, None);
        for fs in ["ext4", "xfs", "btrfs"] {
            let d = with_disk(
                &format!("filesystem_root = \"{fs}\"\ninitrd = \"dracut\"\nencrypt_root = \"luks2\""),
                "[guest]",
            )
            .expect(fs);
            assert_eq!(d.disk_or_default().encrypt_root.as_deref(), Some("luks2"));
        }
        let msg = with_disk("initrd = \"dracut\"\nencrypt_root = \"luks1\"", "[guest]")
            .expect_err("luks1")
            .to_string();
        assert!(msg.contains("luks1") && msg.contains("expected luks2"), "{msg}");
        let msg = with_disk("encrypt_root = \"luks2\"", "[guest]").expect_err("no initrd").to_string();
        assert!(msg.contains("initrd = \"dracut\""), "{msg}");
        let msg = with_disk(
            "filesystem_root = \"erofs\"\nsize_mib = 0\nencrypt_root = \"luks2\"",
            "[guest]",
        )
        .expect_err("erofs")
        .to_string();
        assert!(msg.contains("writable root"), "{msg}");
    }

    #[test]
    fn dracut_without_a_guest_table_is_refused() {
        let msg = with_disk("initrd = \"dracut\"", "").expect_err("no guest").to_string();
        assert!(msg.contains("[guest]"), "{msg}");
    }

    #[test]
    fn a_descriptor_with_no_seed_defaults_to_no_seed_partition() {
        let d = parse(MINIMAL).expect("parse");
        assert!(d.seed.is_none());
        assert_eq!(d.disk_or_default().seed_mib, 0);
        assert_eq!(d.disk_or_default().format, "qcow2");
    }

    #[test]
    fn a_seed_table_and_a_seed_partition_go_together_or_not_at_all() {
        // A seed with nowhere to put it: the documents are read, no partition
        // is written, and the stick boots with no account on it.
        let e = with_disk("seed_mib = 0", "[seed]\npath = \"seed\"")
            .expect_err("seed with no partition must be refused");
        assert!(format!("{e}").contains("no partition"), "{e}");

        // And the reverse: space reserved with nothing to put in it.
        let e = with_disk("seed_mib = 16", "").expect_err("partition with no seed must be refused");
        assert!(format!("{e}").contains("no\n[seed] table") || format!("{e}").contains("[seed] table"), "{e}");

        with_disk("seed_mib = 16", "[seed]\npath = \"seed\"").expect("the matched pair parses");
    }

    #[test]
    fn a_seed_under_the_fat16_floor_is_refused_by_the_line_the_author_wrote() {
        let e = with_disk("seed_mib = 1", "[seed]\npath = \"seed\"").expect_err("under floor");
        let msg = format!("{e}");
        assert!(msg.contains("seed_mib"), "{msg}");
        assert!(msg.contains("0 to omit"), "the message must say how to opt out: {msg}");
    }

    #[test]
    fn only_the_real_output_formats_are_accepted() {
        with_disk("format = \"raw\"", "").expect("raw");
        with_disk("format = \"qcow2\"", "").expect("qcow2");
        with_disk("format = \"iso\"\nfilesystem_root = \"erofs\"", "").expect("iso");
        let e = with_disk("format = \"vmdk\"", "").expect_err("vmdk");
        assert!(format!("{e}").contains("expected qcow2, raw or iso"), "{e}");
    }

    #[test]
    fn a_seed_layout_compose_disk_cannot_write_is_refused_by_name() {
        // instance-setup reads openstack config drives too, but compose-disk
        // writes only the NoCloud document set -- so accepting the word here
        // would produce a seed nothing reads.
        let e = with_disk("seed_mib = 16", "[seed]\nlayout = \"openstack\"\npath = \"seed\"")
            .expect_err("openstack");
        assert!(format!("{e}").contains("expected nocloud or baked"), "{e}");
    }

    #[test]
    fn a_baked_seed_takes_no_partition() {
        let d = with_disk("", "[seed]\nlayout = \"baked\"\npath = \"seed\"").expect("baked, no seed_mib");
        assert!(d.is_baked());
        with_disk("seed_mib = 0", "[seed]\nlayout = \"baked\"\npath = \"seed\"")
            .expect("baked, seed_mib = 0");
        // No [disk] at all defaults seed_mib to 0 as well.
        parse(&format!("{MINIMAL}[seed]\nlayout = \"baked\"\n")).expect("baked, no [disk]");

        let e = with_disk("seed_mib = 16", "[seed]\nlayout = \"baked\"\npath = \"seed\"")
            .expect_err("baked with a partition must be refused");
        let msg = format!("{e}");
        assert!(msg.contains("baked") && msg.contains("seed_mib = 16"), "{msg}");
    }

    #[test]
    fn only_a_nocloud_seed_needs_a_partition() {
        let e = with_disk("", "[seed]\nlayout = \"nocloud\"\npath = \"seed\"")
            .expect_err("nocloud without a partition");
        assert!(format!("{e}").contains("no partition"), "{e}");
        let d = with_disk("seed_mib = 16", "[seed]\npath = \"seed\"").expect("nocloud is the default");
        assert!(!d.is_baked());
    }

    /// A label says there is a volume to find, and a baked seed has none; an
    /// author who wrote one expects a partition that will not exist.
    #[test]
    fn a_baked_seed_refuses_a_label() {
        for label in ["cidata", "custom", ""] {
            let e = with_disk(
                "",
                &format!("[seed]\nlayout = \"baked\"\nlabel = \"{label}\"\npath = \"seed\""),
            )
            .expect_err("label with baked");
            assert!(format!("{e}").contains("Drop the label"), "{e}");
        }
    }

    #[test]
    fn a_nocloud_label_defaults_to_cidata_and_may_be_set() {
        let d = with_disk("seed_mib = 16", "[seed]\nlabel = \"CIDATA\"\npath = \"seed\"").expect("label");
        assert_eq!(d.seed.expect("seed").label.as_deref(), Some("CIDATA"));
    }

    #[test]
    fn an_empty_seed_label_is_refused_because_the_label_is_the_mechanism() {
        let e = with_disk("seed_mib = 16", "[seed]\nlabel = \"\"\npath = \"seed\"")
            .expect_err("empty label");
        assert!(format!("{e}").contains("label"), "{e}");
    }

    #[test]
    fn graphical_autologin_reaches_the_guest_table() {
        let d = parse(
            "[composition]\nname = \"t\"\ntype = \"disk\"\n\
             [packages]\nneeded = [\"+sys\"]\n\
             [guest]\ngraphical_autologin = \"live-usb-user\"\n",
        )
        .expect("parse");
        assert_eq!(
            d.guest.expect("guest").graphical_autologin.as_deref(),
            Some("live-usb-user")
        );
    }

    #[test]
    fn a_minimal_descriptor_parses_and_defaults_the_backend_table() {
        let d = parse(MINIMAL).expect("parse");
        assert_eq!(d.meta.name, "cloud-base");
        assert_eq!(d.meta.kind, Kind::Disk);
        assert_eq!(d.packages.needed, vec!["+sys", "openssh/server"]);
        let disk = d.disk_or_default();
        assert_eq!(disk.size_mib, 4096);
        assert_eq!(disk.filesystem_root, "ext4");
        assert_eq!(disk.esp_label, "ESP");
    }

    #[test]
    fn disk_knobs_override_the_defaults() {
        let d = parse(
            r#"
[composition]
name = "big"
type = "disk"
[packages]
needed = ["bash"]
[disk]
size_mib = 20480
esp_mib = 1024
root_label = "custom-root"
cmdline = "root=PARTUUID=abc rw console=ttyS0"
machine_id = "0ec1a5d4b7f24c0e9a3b6d8f10245c37"
"#,
        )
        .expect("parse");
        let disk = d.disk_or_default();
        assert_eq!(disk.size_mib, 20480);
        assert_eq!(disk.esp_mib, 1024);
        assert_eq!(disk.root_label, "custom-root");
        assert!(disk.cmdline.expect("cmdline").contains("PARTUUID"));
        assert_eq!(disk.machine_id.as_deref(), Some("0ec1a5d4b7f24c0e9a3b6d8f10245c37"));
        // untouched knobs keep their defaults
        assert_eq!(disk.esp_label, "ESP");
    }

    /// A table that does not match the kind means everything in it is
    /// ignored, which is the kind of mistake a file review does not catch.
    #[test]
    fn a_backend_table_that_contradicts_the_kind_is_refused() {
        let err = parse(
            r#"
[composition]
name = "x"
type = "disk"
[packages]
needed = ["bash"]
[oci]
layer_strategy = "merged"
"#,
        )
        .expect_err("should refuse");
        let msg = format!("{err}");
        assert!(msg.contains("[oci]"), "{msg}");
        assert!(msg.contains("disk"), "{msg}");
    }

    #[test]
    fn an_empty_selection_is_refused() {
        let err = parse("[composition]\nname = \"x\"\ntype = \"oci\"\n").expect_err("refuse");
        assert!(format!("{err}").contains("nothing to compose"));
    }

    /// Same rule as --closure: an artifact comes from the current set.
    #[test]
    fn a_version_pin_is_refused() {
        let err = parse(
            "[composition]\nname = \"x\"\ntype = \"disk\"\n[packages]\nneeded = [\"bash=5.3\"]\n",
        )
        .expect_err("refuse");
        assert!(format!("{err}").contains("bash=5.3"), "{err}");
    }

    fn with_root_fs(fs: &str) -> String {
        format!(
            "[composition]\nname = \"x\"\ntype = \"disk\"\n[packages]\nneeded = [\"bash\"]\n\
             [disk]\nfilesystem_root = \"{fs}\"\n"
        )
    }

    #[test]
    fn every_writable_root_filesystem_is_accepted() {
        for fs in ["ext4", "xfs", "btrfs"] {
            let d = parse(&with_root_fs(fs)).unwrap_or_else(|e| panic!("{fs}: {e}"));
            assert_eq!(d.disk_or_default().filesystem_root, fs);
        }
    }

    /// The message has to list what is available, or the author of a rejected
    /// descriptor has to read the source to find out.
    #[test]
    fn an_unknown_root_filesystem_names_every_one_that_works() {
        let err = parse(&with_root_fs("zfs")).expect_err("refuse");
        let msg = format!("{err}");
        assert!(msg.contains("zfs"), "{msg}");
        for named in ["ext4", "xfs", "btrfs", "erofs"] {
            assert!(msg.contains(named), "{named} missing from: {msg}");
        }
    }

    #[test]
    fn a_hybrid_erofs_iso_is_accepted() {
        let d = with_disk(
            "format = \"iso\"\nfilesystem_root = \"erofs\"\nfirmware = \"hybrid\"\n\
             root_label = \"UR_LIVE\"",
            "",
        )
        .expect("iso");
        assert_eq!(d.disk_or_default().format, "iso");
    }

    #[test]
    fn an_iso_needs_an_erofs_root() {
        let err = with_disk("format = \"iso\"\nfilesystem_root = \"ext4\"", "").expect_err("ext4");
        assert!(format!("{err}").contains("\"erofs\""), "{err}");
    }

    /// The live shape, on a medium that has partitions to put it in.
    #[test]
    fn erofs_is_accepted_for_a_disk_image() {
        for f in ["qcow2", "raw"] {
            let d = with_disk(
                &format!("format = \"{f}\"\nfilesystem_root = \"erofs\"\nsize_mib = 0"),
                "",
            )
            .unwrap_or_else(|e| panic!("{f}: {e}"));
            assert_eq!(d.disk_or_default().filesystem_root, "erofs");
            assert_eq!(d.disk_or_default().size_mib, 0);
        }
    }

    /// An ext4 is built to fill the partition it is given, so it cannot be
    /// asked to be as small as its contents.
    #[test]
    fn a_writable_root_cannot_be_sized_to_its_contents() {
        for fs in ["ext4", "xfs", "btrfs"] {
            let err =
                with_disk(&format!("filesystem_root = \"{fs}\"\nsize_mib = 0"), "").expect_err(fs);
            let msg = format!("{err}");
            assert!(msg.contains("size_mib"), "{fs}: {msg}");
            assert!(msg.contains(fs), "{fs}: {msg}");
        }
    }

    /// The floor is FAT32's, not a guess: under it the volume is a FAT16 with
    /// a FAT32 BPB, which Linux mounts and firmware refuses.
    #[test]
    fn an_esp_under_the_fat32_floor_is_refused_by_the_line_the_author_wrote() {
        let min = compose_disk::min_esp_bytes() / (1024 * 1024);
        let err = with_disk(&format!("esp_mib = {}", min - 1), "").expect_err("refuse");
        let msg = format!("{err}");
        assert!(msg.contains("esp_mib"), "{msg}");
        assert!(msg.contains(&min.to_string()), "{msg}");
        with_disk(&format!("esp_mib = {min}"), "").expect("the floor itself is fine");
    }

    #[test]
    fn a_size_whose_bytes_overflow_is_refused() {
        for key in ["size_mib", "esp_mib", "overlay_size_mib", "seed_mib"] {
            let e = with_disk(&format!("{key} = 17592186044416"), "[seed]\npath = \"seed\"")
                .expect_err(key);
            let msg = e.to_string();
            assert!(msg.contains(&format!("[disk].{key} = 17592186044416 is too large")), "{msg}");
        }
    }

    /// An ISO's FAT lives inside the El Torito image and is sized to what it
    /// holds, so esp_mib is not consulted and must not be judged.
    #[test]
    fn an_iso_ignores_esp_mib() {
        with_disk(
            "format = \"iso\"\nfilesystem_root = \"erofs\"\nesp_mib = 8\n\
             root_label = \"UR_LIVE\"",
            "",
        )
        .expect("iso");
    }

    /// An ISO is sized to its tree, so size_mib is not consulted either way.
    #[test]
    fn an_iso_ignores_size_mib() {
        with_disk(
            "format = \"iso\"\nfilesystem_root = \"erofs\"\nsize_mib = 0\n\
             root_label = \"UR_LIVE\"",
            "",
        )
        .expect("iso");
    }

    #[test]
    fn hybrid_firmware_is_for_an_iso_only() {
        let err = with_disk("firmware = \"hybrid\"", "").expect_err("disk");
        assert!(format!("{err}").contains("isolinux"), "{err}");
    }

    #[test]
    fn an_iso_carries_no_seed() {
        let base = "format = \"iso\"\nfilesystem_root = \"erofs\"";
        let err = with_disk(&format!("{base}\nseed_mib = 64"), "[seed]\nlayout = \"nocloud\"")
            .expect_err("seed");
        assert!(format!("{err}").contains("cidata"), "{err}");
        let err = with_disk(base, "[seed]\nlayout = \"baked\"").expect_err("baked");
        assert!(format!("{err}").contains("cidata"), "{err}");
    }

    #[test]
    fn grub_and_bios_are_refused_by_name() {
        for (k, v) in [("bootloader", "grub"), ("firmware", "bios")] {
            let err = parse(&format!(
                "[composition]\nname = \"x\"\ntype = \"disk\"\n[packages]\nneeded = [\"bash\"]\n\
                 [disk]\n{k} = \"{v}\"\n"
            ))
            .expect_err("refuse");
            assert!(format!("{err}").contains(v), "{err}");
        }
    }

    /// serde names the field, the line and every valid variant, which is
    /// more useful than anything hand-written here would be.
    #[test]
    fn an_unknown_type_names_the_field_and_the_valid_ones() {
        let err = parse("[composition]\nname = \"x\"\ntype = \"floppy\"\n").expect_err("refuse");
        let msg = format!("{err}");
        assert!(msg.contains("floppy"), "{msg}");
        assert!(msg.contains("disk") && msg.contains("oci"), "{msg}");
    }

    #[test]
    fn a_wsl_descriptor_carrying_an_oci_table_is_refused() {
        let err = parse(
            "[composition]\nname = \"x\"\ntype = \"wsl\"\n[packages]\nneeded = [\"bash\"]\n\
             [oci]\nlabels = { a = \"b\" }\n",
        )
        .expect_err("refuse");
        assert!(format!("{err}").contains("[oci]"), "{err}");
    }

    fn squashfs_doc(table: &str) -> Result<CompositionToml, Error> {
        parse(&format!(
            "[composition]\nname = \"x\"\ntype = \"squashfs\"\n[packages]\nneeded = [\"bash\"]\n{table}"
        ))
    }

    #[test]
    fn an_absent_squashfs_table_means_the_backend_defaults() {
        let d = squashfs_doc("").expect("parse");
        assert_eq!(d.meta.kind, Kind::Squashfs);
        assert_eq!(
            d.squashfs_options(),
            compose_squashfs::SquashfsOptions::default()
        );
        let d = squashfs_doc("[squashfs]\n").expect("parse");
        assert_eq!(
            d.squashfs_options(),
            compose_squashfs::SquashfsOptions::default()
        );
    }

    #[test]
    fn squashfs_keys_reach_the_options() {
        use compose_squashfs::Compression as C;
        let cases = [
            (
                "compression = \"gzip\"\nlevel = 9",
                C::Gzip { level: Some(9) },
                128,
            ),
            (
                "compression = \"zstd\"\nlevel = 22\nblock_size_kib = 1024",
                C::Zstd { level: Some(22) },
                1024,
            ),
            (
                "compression = \"lzo\"\nlevel = 1\nblock_size_kib = 4",
                C::Lzo { level: Some(1) },
                4,
            ),
            ("compression = \"xz\"", C::Xz, 128),
            ("compression = \"lz4\"\nblock_size_kib = 64", C::Lz4, 64),
            ("level = 3", C::Gzip { level: Some(3) }, 128),
        ];
        for (table, compression, kib) in cases {
            let d = squashfs_doc(&format!("[squashfs]\n{table}\n")).expect(table);
            let o = d.squashfs_options();
            assert_eq!(
                o,
                compose_squashfs::SquashfsOptions {
                    compression,
                    block_size: kib * 1024
                },
                "{table}"
            );
            o.validate().unwrap();
        }
    }

    #[test]
    fn bad_squashfs_values_are_refused_naming_the_key() {
        let cases = [
            ("compression = \"brotli\"", "[squashfs].compression"),
            ("level = 0", "[squashfs].level"),
            ("level = 10", "[squashfs].level"),
            ("compression = \"zstd\"\nlevel = 23", "[squashfs].level"),
            ("compression = \"zstd\"\nlevel = -1", "[squashfs].level"),
            ("compression = \"xz\"\nlevel = 6", "[squashfs].level"),
            ("compression = \"lz4\"\nlevel = 1", "[squashfs].level"),
            ("block_size_kib = 2", "[squashfs].block_size_kib"),
            ("block_size_kib = 96", "[squashfs].block_size_kib"),
            ("block_size_kib = 2048", "[squashfs].block_size_kib"),
            ("block_size_kib = 0", "[squashfs].block_size_kib"),
        ];
        for (table, key) in cases {
            let e = squashfs_doc(&format!("[squashfs]\n{table}\n"))
                .expect_err(table)
                .to_string();
            assert!(e.contains(key), "{table}: {e}");
        }
    }

    #[test]
    fn an_unknown_squashfs_key_is_refused() {
        let e = squashfs_doc("[squashfs]\nblock_size = 131072\n")
            .expect_err("refuse")
            .to_string();
        assert!(e.contains("block_size"), "{e}");
    }

    #[test]
    fn a_squashfs_table_on_another_kind_and_another_table_on_squashfs_are_refused() {
        let e = parse(
            "[composition]\nname = \"x\"\ntype = \"disk\"\n[packages]\nneeded = [\"bash\"]\n\
             [squashfs]\ncompression = \"xz\"\n",
        )
        .expect_err("refuse")
        .to_string();
        assert!(e.contains("[squashfs]") && e.contains("\"disk\""), "{e}");
        let e = squashfs_doc("[disk]\nsize_mib = 1024\n")
            .expect_err("refuse")
            .to_string();
        assert!(e.contains("[disk]") && e.contains("\"squashfs\""), "{e}");
    }

    #[test]
    fn every_type_in_the_spec_parses() {
        for k in [
            "slice", "disk", "oci", "wsl", "pkgtar", "fhs", "pins", "squashfs",
        ] {
            let d = parse(&format!(
                "[composition]\nname = \"x\"\ntype = \"{k}\"\n[packages]\nneeded = [\"bash\"]\n"
            ))
            .expect("parse");
            assert_eq!(d.meta.kind.as_str(), k);
        }
    }

    const CHAINED: &str = r#"
[composition]
name = "x"
type = "disk"
[[repos]]
name = "Base"
path = "/data/repo/Base"
trust_key = "aa"
[[repos]]
name = "Common"
path = "rel/Common"
trust_key = "bb"
[packages]
needed = ["bash"]
"#;

    /// File order is chain order, lowest precedence first, so the later entry
    /// must outrank the earlier one.
    #[test]
    fn repo_order_in_the_file_is_chain_order() {
        let d = parse(CHAINED).expect("parse");
        let cfgs = configs(&d, "/img/composition.toml");
        assert_eq!(cfgs.len(), 2);
        assert_eq!(cfgs[0].name, "Base");
        assert_eq!(cfgs[1].name, "Common");
        assert!(
            cfgs[1].priority > cfgs[0].priority,
            "later entry must outrank earlier: {:?}",
            cfgs.iter().map(|c| (c.name.clone(), c.priority)).collect::<Vec<_>>()
        );
    }

    /// A composition and its repos should move as a unit.
    #[test]
    fn relative_repo_paths_resolve_against_the_descriptor() {
        let d = parse(CHAINED).expect("parse");
        let cfgs = configs(&d, "/img/composition.toml");
        assert_eq!(cfgs[0].path.as_deref(), Some(Path::new("/data/repo/Base")));
        assert_eq!(cfgs[1].path.as_deref(), Some(Path::new("/img/rel/Common")));
    }

    /// Trust is per repo because it is per repo in reality -- Base and Common
    /// are signed by different keys.
    #[test]
    fn trust_keys_are_collected_from_every_repo() {
        let d = parse(CHAINED).expect("parse");
        let keys = d.trust_keys(Path::new("/img/composition.toml")).expect("keys");
        assert_eq!(keys, vec!["aa".to_string(), "bb".to_string()]);
    }

    #[test]
    fn a_trust_key_file_contributes_every_key_it_lists() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("Base.keys"), "aa  # v1\ncc  # clerk 1\n").unwrap();
        let d = parse(&CHAINED.replace(
            "trust_key = \"aa\"",
            "trust_key_file = \"Base.keys\"",
        ))
        .expect("parse");
        let keys = d.trust_keys(&tmp.path().join("composition.toml")).expect("keys");
        assert_eq!(keys, vec!["aa".to_string(), "bb".to_string(), "cc".to_string()]);
    }

    #[test]
    fn a_repo_with_both_path_and_url_is_refused() {
        let err = parse(
            "[composition]\nname=\"x\"\ntype=\"oci\"\n[[repos]]\nname=\"r\"\n\
             path=\"/a\"\nurl=\"https://b\"\n[packages]\nneeded=[\"bash\"]\n",
        )
        .expect_err("refuse");
        assert!(format!("{err}").contains("both path and url"), "{err}");
    }

    #[test]
    fn a_remote_repo_without_a_tuf_root_is_refused() {
        let err = parse(
            "[composition]\nname=\"x\"\ntype=\"oci\"\n[[repos]]\nname=\"r\"\n\
             url=\"https://b\"\n[packages]\nneeded=[\"bash\"]\n",
        )
        .expect_err("refuse");
        assert!(format!("{err}").contains("tuf_root"), "{err}");
    }

    #[test]
    fn a_repo_entry_carries_its_sbom_identity() {
        let text = "[composition]\nname=\"x\"\ntype=\"oci\"\n[[repos]]\nname=\"r\"\n\
                    url=\"http://mirror.lan/r\"\ntuf_root=\"/t\"\ncanonical_url=\"https://pub.example/r\"\n\
                    supplier=\"The Example Project\"\n[packages]\nneeded=[\"bash\"]\n";
        let doc = parse(text).expect("parse");
        let r = doc.resolve_repos(Path::new("/d/x.toml"), &[], Path::new("/none")).unwrap();
        assert_eq!(r[0].config.public_url(), Some("https://pub.example/r"));
        assert_eq!(r[0].config.supplier.as_deref(), Some("The Example Project"));
        let err = parse(&text.replace("https://pub.example/r", "pub.example/r")).expect_err("refuse");
        assert!(format!("{err}").contains("not an http(s) URL"), "{err}");
    }

    #[test]
    fn a_repo_with_neither_path_nor_url_is_refused() {
        let err = parse(
            "[composition]\nname=\"x\"\ntype=\"oci\"\n[[repos]]\nname=\"r\"\n\
             [packages]\nneeded=[\"bash\"]\n",
        )
        .expect_err("refuse");
        assert!(format!("{err}").contains("neither path nor url"), "{err}");
    }

    /// No [[repos]] means fall back to the command line, so existing
    /// invocations keep working.
    #[test]
    fn a_descriptor_without_repos_names_none() {
        let d = parse(MINIMAL).expect("parse");
        assert!(configs(&d, "/img/c.toml").is_empty());
        assert!(d.trust_keys(Path::new("/img/c.toml")).expect("keys").is_empty());
    }

    #[test]
    fn default_output_sits_beside_the_descriptor() {
        assert_eq!(
            default_output(Path::new("/img/web.toml"), "web", "qcow2"),
            PathBuf::from("/img/web.qcow2")
        );
    }
}
