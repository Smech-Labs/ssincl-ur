//! The seed an image or an install provisions its account from.
//!
//! A cloud instance gets its seed from the hypervisor as an attached config
//! drive. An image written to a USB stick and booted on bare metal has no
//! hypervisor to attach one, so a [`SeedLayout::NoCloud`] seed travels inside
//! the image as its own partition, found by filesystem label. In that mode
//! instance-setup writes into `/run/credstore`, a tmpfs, so the partition is
//! re-read on every boot and has to stay attached for the account to exist.
//! Being a separate partition is also what lets an operator revise it: plug
//! the stick into any machine and `cidata` mounts with `user-data` on top.
//!
//! An installed disk wants the opposite, so a [`SeedLayout::Baked`] seed has
//! no partition: the target's own `instance-setup --offline` writes the
//! account into the mounted root once, at install time. See [`bake`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::Error;
use crate::gpt::{self, GptLayout};

/// The label instance-setup looks for under `/dev/disk/by-label` to recognise
/// a NoCloud seed. FAT stores it upper-cased and instance-setup compares
/// case-insensitively, so the spelling here is the documented lower-case one.
pub const NOCLOUD_LABEL: &str = "cidata";

/// A comfortable seed: the documents are a few KiB, and the slack leaves room
/// for an operator to drop an ssh key or a longer user-data in later without
/// repartitioning.
pub const DEFAULT_SEED_BYTES: u64 = 16 * 1024 * 1024;

/// How the seed documents reach instance-setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeedLayout {
    /// A FAT partition labelled [`SeedSpec::label`], read on every boot.
    #[default]
    NoCloud,
    /// No partition: the target's instance-setup runs offline against the
    /// installed root. Only an in-place install onto a device can do this.
    Baked,
}

/// Where the target's instance-setup lives, relative to its root.
pub const INSTANCE_SETUP_BIN: &str = "usr/bin/instance-setup";

/// The NoCloud documents to write onto the seed partition, or to bake.
///
/// Every field is optional in the format, and instance-setup treats a seed
/// carrying only `user_data` as legitimate. `meta_data` is written anyway when
/// supplied because it is where the instance id lives, and an instance id is
/// what a first-boot guard would key on.
#[derive(Debug, Clone, Default)]
pub struct SeedSpec {
    pub layout: SeedLayout,
    /// The seed partition's size. Must be 0 for [`SeedLayout::Baked`].
    pub bytes: u64,
    pub label: String,
    pub meta_data: Option<String>,
    pub user_data: Option<String>,
    pub network_config: Option<String>,
}

impl SeedSpec {
    /// A NoCloud seed of the default size carrying `user_data`.
    pub fn nocloud(user_data: impl Into<String>) -> SeedSpec {
        SeedSpec {
            layout: SeedLayout::NoCloud,
            bytes: DEFAULT_SEED_BYTES,
            label: NOCLOUD_LABEL.to_string(),
            meta_data: None,
            user_data: Some(user_data.into()),
            network_config: None,
        }
    }

    /// A baked seed carrying `user_data`: no partition, no label.
    pub fn baked(user_data: impl Into<String>) -> SeedSpec {
        SeedSpec {
            layout: SeedLayout::Baked,
            bytes: 0,
            label: String::new(),
            meta_data: None,
            user_data: Some(user_data.into()),
            network_config: None,
        }
    }

    /// The bytes the partition table reserves for this seed.
    pub fn partition_bytes(&self) -> u64 {
        match self.layout {
            SeedLayout::NoCloud => self.bytes,
            SeedLayout::Baked => 0,
        }
    }

    /// The documents as (filename on the seed, content) pairs, in the order
    /// they are written. Absent documents are omitted rather than written
    /// empty: instance-setup distinguishes "no document" from "empty
    /// document", and an empty `user-data` is a parse error, not a no-op.
    pub fn documents(&self) -> Vec<(&'static str, &str)> {
        let mut v = Vec::new();
        if let Some(s) = &self.meta_data {
            v.push(("meta-data", s.as_str()));
        }
        if let Some(s) = &self.user_data {
            v.push(("user-data", s.as_str()));
        }
        if let Some(s) = &self.network_config {
            v.push(("network-config", s.as_str()));
        }
        v
    }
}

/// Format the seed partition and write the documents onto it.
///
/// `work` is a scratch directory to stage each document in, because mtools
/// copies from a file rather than from a stream.
pub fn write_seed(
    raw: &Path,
    layout: &GptLayout,
    work: &Path,
    spec: &SeedSpec,
) -> Result<(), Error> {
    gpt::format_seed(raw, layout, &spec.label)?;
    std::fs::create_dir_all(work).map_err(|e| Error::io(work, e))?;
    for (name, body) in spec.documents() {
        let staged = work.join(name);
        std::fs::write(&staged, body).map_err(|e| Error::io(&staged, e))?;
        // Pinned rather than copied as-written: these are created fresh by
        // every compose, so their mtime is always `now`, and mcopy would
        // stamp the FAT entry with it.
        gpt::seed_put_pinned(raw, layout, &staged, name)?;
    }
    Ok(())
}

/// Which instance-setup a bake runs: `override_bin` when given (the
/// `INSTANCE_SETUP_BIN` hook, as `BOOT_MANAGER_BIN` is for boot-manager),
/// otherwise the target's own.
pub(crate) fn instance_setup_bin(root: &Path, override_bin: Option<OsString>) -> PathBuf {
    override_bin
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(INSTANCE_SETUP_BIN))
}

/// Provision the account into the installed `root` by running the target's
/// instance-setup offline against it, with `INSTANCE_SETUP_BIN` overriding
/// which binary runs.
///
/// Every failure is fatal, a missing binary included: the whole point of a
/// baked seed is an installed disk that has its account.
pub fn bake(root: &Path, work: &Path, spec: &SeedSpec) -> Result<(), Error> {
    let bin = instance_setup_bin(root, std::env::var_os("INSTANCE_SETUP_BIN"));
    bake_with(&bin, root, work, spec)
}

pub(crate) fn bake_with(bin: &Path, root: &Path, work: &Path, spec: &SeedSpec) -> Result<(), Error> {
    if !bin.exists() {
        return Err(Error::Layout(format!(
            "[seed] layout = \"baked\" runs the target's instance-setup, and there is none \
             at {}; add instance-setup to the composition, or use layout = \"nocloud\" \
             with a seed partition",
            bin.display()
        )));
    }
    let Some(user_data) = &spec.user_data else {
        return Err(Error::Layout(
            "a baked seed has no user-data, so there is no account to bake".into(),
        ));
    };
    let dir = work.join("seed");
    std::fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
    let ud = dir.join("user-data");
    std::fs::write(&ud, user_data).map_err(|e| Error::io(&ud, e))?;
    let out = Command::new(bin)
        .args(bake_argv(root, &ud))
        .output()
        .map_err(|e| Error::io(bin, e))?;
    // The user-data carries a password hash; it does not outlive the run.
    let _ = std::fs::remove_file(&ud);
    if !out.status.success() {
        return Err(Error::Tool {
            tool: "instance-setup --offline".into(),
            code: out.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    eprint!("{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}

fn bake_argv(root: &Path, user_data: &Path) -> Vec<OsString> {
    vec![
        "--offline".into(),
        "--root".into(),
        root.into(),
        "-u".into(),
        user_data.into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nocloud_defaults_to_the_label_instance_setup_looks_for() {
        let s = SeedSpec::nocloud("#cloud-config\n");
        assert_eq!(s.label, "cidata");
        assert_eq!(s.bytes, DEFAULT_SEED_BYTES);
    }

    #[test]
    fn documents_are_written_in_nocloud_order() {
        let s = SeedSpec {
            layout: SeedLayout::NoCloud,
            bytes: DEFAULT_SEED_BYTES,
            label: NOCLOUD_LABEL.into(),
            meta_data: Some("instance-id: live\n".into()),
            user_data: Some("#cloud-config\n".into()),
            network_config: Some("version: 2\n".into()),
        };
        let names: Vec<_> = s.documents().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["meta-data", "user-data", "network-config"]);
    }

    #[test]
    fn absent_documents_are_omitted_not_written_empty() {
        let s = SeedSpec::nocloud("#cloud-config\n");
        let names: Vec<_> = s.documents().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["user-data"]);
    }

    #[test]
    fn default_seed_size_clears_the_layout_minimum() {
        const { assert!(DEFAULT_SEED_BYTES >= GptLayout::MIN_SEED_BYTES) };
    }

    #[test]
    fn a_baked_seed_reserves_no_partition() {
        let mut s = SeedSpec::baked("#cloud-config\n");
        assert_eq!(s.partition_bytes(), 0);
        s.bytes = DEFAULT_SEED_BYTES;
        assert_eq!(s.partition_bytes(), 0);
        assert_eq!(SeedSpec::nocloud("x").partition_bytes(), DEFAULT_SEED_BYTES);
    }

    #[test]
    fn the_bake_runs_the_targets_own_instance_setup_unless_overridden() {
        let root = Path::new("/run/pkg-compose-sdb.root");
        assert_eq!(
            instance_setup_bin(root, None),
            Path::new("/run/pkg-compose-sdb.root/usr/bin/instance-setup")
        );
        assert_eq!(
            instance_setup_bin(root, Some("/tmp/fake".into())),
            Path::new("/tmp/fake")
        );
    }

    fn fake_instance_setup(dir: &Path, body: &str) -> PathBuf {
        let bin = dir.join("instance-setup");
        crate::write_stand_in(&bin, &format!("#!/bin/sh\n{body}\n"));
        bin
    }

    #[test]
    fn the_bake_hands_instance_setup_the_root_and_the_user_data() {
        let t = tempfile::tempdir().unwrap();
        let (root, work) = (t.path().join("root"), t.path().join("work"));
        std::fs::create_dir_all(&root).unwrap();
        let log = t.path().join("argv");
        let seen = t.path().join("seen-user-data");
        let bin = fake_instance_setup(
            t.path(),
            &format!(
                "for a in \"$@\"; do echo \"$a\"; done > {}\ncp \"$5\" {}",
                log.display(),
                seen.display()
            ),
        );
        bake_with(&bin, &root, &work, &SeedSpec::baked("#cloud-config\nusers: []\n")).unwrap();

        let argv = std::fs::read_to_string(&log).unwrap();
        let ud = work.join("seed/user-data");
        assert_eq!(
            argv.lines().collect::<Vec<_>>(),
            [
                "--offline",
                "--root",
                root.to_str().unwrap(),
                "-u",
                ud.to_str().unwrap()
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            "#cloud-config\nusers: []\n"
        );
        assert!(!ud.exists(), "the user-data carries a hash and must not linger");
    }

    #[test]
    fn a_failed_bake_fails_with_instance_setups_stderr() {
        let t = tempfile::tempdir().unwrap();
        let bin = fake_instance_setup(t.path(), "echo 'users: bad account name' >&2\nexit 3");
        let e = bake_with(&bin, t.path(), &t.path().join("w"), &SeedSpec::baked("x"))
            .expect_err("nonzero exit must fail the compose");
        match e {
            Error::Tool { code, stderr, .. } => {
                assert_eq!(code, 3);
                assert!(stderr.contains("bad account name"), "{stderr}");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn a_target_without_instance_setup_is_refused_by_name() {
        let t = tempfile::tempdir().unwrap();
        let e = bake(t.path(), &t.path().join("w"), &SeedSpec::baked("x"))
            .expect_err("no binary");
        let msg = e.to_string();
        assert!(msg.contains("usr/bin/instance-setup"), "{msg}");
        assert!(msg.contains("baked"), "{msg}");
    }

    #[test]
    fn a_baked_seed_without_user_data_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let bin = fake_instance_setup(t.path(), "exit 0");
        let spec = SeedSpec {
            user_data: None,
            ..SeedSpec::baked("")
        };
        let e = bake_with(&bin, t.path(), &t.path().join("w"), &spec).expect_err("no user-data");
        assert!(e.to_string().contains("user-data"), "{e}");
    }

    #[test]
    fn an_instance_setup_killed_by_a_signal_reports_no_exit_code() {
        let t = tempfile::tempdir().unwrap();
        let bin = fake_instance_setup(t.path(), "kill -9 $$");
        let r = bake_with(&bin, t.path(), &t.path().join("w"), &SeedSpec::baked("x"));
        assert!(matches!(&r, Err(Error::Tool { code: -1, .. })), "{r:?}");
    }

    #[test]
    fn a_seed_that_cannot_be_formatted_is_not_written() {
        let t = tempfile::tempdir().unwrap();
        let l = GptLayout::new_with_seed(64 * gpt::ALIGN, 16 * gpt::ALIGN, 8 * gpt::ALIGN).unwrap();
        let raw = t.path().join("no-such-dir/d.raw");
        let r = write_seed(&raw, &l, &t.path().join("w"), &SeedSpec::nocloud("x"));
        assert!(r.is_err(), "{r:?}");
        assert!(!t.path().join("w").exists());
    }
}
