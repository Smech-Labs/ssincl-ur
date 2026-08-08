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

/// What the descriptor builds. Mirrors `[composition].type` in images.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Slice,
    Disk,
    Oci,
    Pkgtar,
    Fhs,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Slice => "slice",
            Kind::Disk => "disk",
            Kind::Oci => "oci",
            Kind::Pkgtar => "pkgtar",
            Kind::Fhs => "fhs",
        }
    }
}

#[derive(Debug, Deserialize)]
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
}

#[derive(Debug, Default, Deserialize)]
pub struct Packages {
    /// Top-level selection, in the `--closure` grammar: a bare name,
    /// `name/subpkg`, or `+set`.
    #[serde(default)]
    pub needed: Vec<String>,
    #[serde(default)]
    pub excluded: Vec<String>,
}

/// `[disk]`. Defaults match compose-disk's, so a minimal descriptor composes
/// the same image the built-in defaults would.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct DiskTable {
    pub size_mib: u64,
    pub esp_mib: u64,
    pub firmware: String,
    pub bootloader: String,
    /// `ext4` is the writable-root shape that boots today; `erofs` is the spec
    /// layout and still scaffold, refused by name rather than silently
    /// downgraded.
    pub filesystem_root: String,
    pub overlay_size_mib: u64,
    pub esp_label: String,
    pub root_label: String,
    pub machine_id: Option<String>,
    /// Not optional in practice: these images carry no initramfs, so the root
    /// must be named by PARTUUID -- a bare kernel cannot resolve a label.
    pub cmdline: Option<String>,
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
            esp_label: "URLINUXESP".into(),
            root_label: "urlinux-root".into(),
            machine_id: None,
            cmdline: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct OciTable {
    pub layer_strategy: String,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SliceTable {
    pub mode: String,
    pub base: Option<String>,
}

#[derive(Debug, Deserialize)]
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

        // The backend table has to match the kind, or everything the author
        // wrote in the wrong table is silently ignored.
        let present: Vec<&str> = [
            self.disk.is_some().then_some("disk"),
            self.oci.is_some().then_some("oci"),
            self.slice.is_some().then_some("slice"),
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

        if self.packages.needed.is_empty() {
            return Err(Error::InvalidArg(format!(
                "{where_}: [packages].needed is empty; there is nothing to compose"
            )));
        }
        crate::common::reject_version_pins(&self.packages.needed)?;

        if let Some(disk) = &self.disk {
            match disk.filesystem_root.as_str() {
                "ext4" => {}
                "erofs" => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].filesystem_root = \"erofs\" is the spec layout \
                         (signed read-only /usr + writable /etc,/var) and is still scaffold \
                         in compose-disk. Use \"ext4\" for the writable-root shape that boots \
                         today."
                    )));
                }
                other => {
                    return Err(Error::InvalidArg(format!(
                        "{where_}: [disk].filesystem_root = \"{other}\"; expected ext4 or erofs"
                    )));
                }
            }
            if disk.bootloader != "systemd-boot" {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].bootloader = \"{}\"; only systemd-boot is implemented",
                    disk.bootloader
                )));
            }
            if disk.firmware != "uefi" {
                return Err(Error::InvalidArg(format!(
                    "{where_}: [disk].firmware = \"{}\"; only uefi is implemented",
                    disk.firmware
                )));
            }
        }

        Ok(())
    }

    /// The `[disk]` table, defaulted when the file omits it.
    pub fn disk_or_default(&self) -> DiskTable {
        match &self.disk {
            Some(_) => {
                // Deserialize again through Default so callers get an owned
                // value without DiskTable needing Clone.
                let d = self.disk.as_ref().expect("checked");
                DiskTable {
                    size_mib: d.size_mib,
                    esp_mib: d.esp_mib,
                    firmware: d.firmware.clone(),
                    bootloader: d.bootloader.clone(),
                    filesystem_root: d.filesystem_root.clone(),
                    overlay_size_mib: d.overlay_size_mib,
                    esp_label: d.esp_label.clone(),
                    root_label: d.root_label.clone(),
                    machine_id: d.machine_id.clone(),
                    cmdline: d.cmdline.clone(),
                }
            }
            None => DiskTable::default(),
        }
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

    const MINIMAL: &str = r#"
[composition]
name = "cloud-base"
type = "disk"
[packages]
needed = ["+sys", "openssh/server"]
"#;

    #[test]
    fn a_minimal_descriptor_parses_and_defaults_the_backend_table() {
        let d = parse(MINIMAL).expect("parse");
        assert_eq!(d.meta.name, "cloud-base");
        assert_eq!(d.meta.kind, Kind::Disk);
        assert_eq!(d.packages.needed, vec!["+sys", "openssh/server"]);
        let disk = d.disk_or_default();
        assert_eq!(disk.size_mib, 4096);
        assert_eq!(disk.filesystem_root, "ext4");
        assert_eq!(disk.esp_label, "URLINUXESP");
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
        assert_eq!(disk.esp_label, "URLINUXESP");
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

    #[test]
    fn erofs_is_refused_by_name_rather_than_silently_downgraded() {
        let err = parse(
            "[composition]\nname = \"x\"\ntype = \"disk\"\n[packages]\nneeded = [\"bash\"]\n\
             [disk]\nfilesystem_root = \"erofs\"\n",
        )
        .expect_err("refuse");
        let msg = format!("{err}");
        assert!(msg.contains("erofs"), "{msg}");
        assert!(msg.contains("scaffold"), "{msg}");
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
    fn every_type_in_the_spec_parses() {
        for k in ["slice", "disk", "oci", "pkgtar", "fhs"] {
            let d = parse(&format!(
                "[composition]\nname = \"x\"\ntype = \"{k}\"\n[packages]\nneeded = [\"bash\"]\n"
            ))
            .expect("parse");
            assert_eq!(d.meta.kind.as_str(), k);
        }
    }

    #[test]
    fn default_output_sits_beside_the_descriptor() {
        assert_eq!(
            default_output(Path::new("/img/web.toml"), "web", "qcow2"),
            PathBuf::from("/img/web.qcow2")
        );
    }
}
