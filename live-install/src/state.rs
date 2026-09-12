//! The wizard, as a value.
//!
//! The GUI renders this and calls into it; it holds no decisions of its own.
//! That split is what lets the component carry a coverage requirement at all,
//! since a GTK widget tree cannot.

use crate::probe::Disk;
use crate::profile::Profile;
use crate::seed;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Step {
    #[default]
    Profile,
    Disk,
    Identity,
    Install,
}

#[derive(Debug, Default, Clone)]
pub struct Identity {
    pub hostname: String,
    pub user: String,
    pub password: String,
    pub confirm: String,
}

/// Why the Continue button is insensitive, in the words the screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blocker {
    NoProfileChosen,
    NoDiskChosen,
    NoEligibleDisk,
    HostnameInvalid,
    UserInvalid,
    PasswordEmpty,
    PasswordMismatch,
}

impl std::fmt::Display for Blocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Blocker::NoProfileChosen => write!(f, "choose what to install"),
            Blocker::NoDiskChosen => write!(f, "choose a disk"),
            Blocker::NoEligibleDisk => {
                write!(f, "no disk on this machine is empty enough to install onto")
            }
            Blocker::HostnameInvalid => write!(
                f,
                "a host name is letters, digits and hyphens, and does not start or end with one"
            ),
            Blocker::UserInvalid => write!(
                f,
                "a user name is up to 32 letters, digits, and _ - . and does not start with - or ."
            ),
            Blocker::PasswordEmpty => write!(f, "enter a password"),
            Blocker::PasswordMismatch => write!(f, "the two passwords do not match"),
        }
    }
}

#[derive(Debug, Default)]
pub struct Wizard {
    pub step: Step,
    pub profiles: Vec<Profile>,
    pub chosen_profile: Option<usize>,
    /// Measured by the chosen profile's dry run; the disk floor.
    pub floor_bytes: u64,
    pub disks: Vec<Disk>,
    pub chosen_disk: Option<usize>,
    pub identity: Identity,
}

impl Wizard {
    pub fn with_profiles(profiles: Vec<Profile>) -> Self {
        let chosen_profile = profiles.iter().position(|p| p.default);
        Wizard {
            profiles,
            chosen_profile,
            ..Wizard::default()
        }
    }

    pub fn profile(&self) -> Option<&Profile> {
        self.chosen_profile.and_then(|i| self.profiles.get(i))
    }

    pub fn disk(&self) -> Option<&Disk> {
        self.chosen_disk.and_then(|i| self.disks.get(i))
    }

    /// Choosing a disk is only possible for an eligible one; the ineligible
    /// rows are shown so their reason is readable, not so they can be picked.
    pub fn choose_disk(&mut self, index: usize) -> bool {
        match self.disks.get(index) {
            Some(d) if d.eligible() => {
                self.chosen_disk = Some(index);
                true
            }
            _ => false,
        }
    }

    /// Replacing the disk list drops a selection that is no longer eligible,
    /// which is what makes the refresh button safe.
    pub fn set_disks(&mut self, disks: Vec<Disk>) {
        let keep = self
            .disk()
            .map(|d| d.node.clone())
            .and_then(|node| disks.iter().position(|d| d.node == node && d.eligible()));
        self.disks = disks;
        self.chosen_disk = keep;
    }

    /// What stands between this step and the next one.
    pub fn blocker(&self) -> Option<Blocker> {
        match self.step {
            Step::Profile if self.profile().is_none() => Some(Blocker::NoProfileChosen),
            Step::Profile => None,
            Step::Disk => {
                if self.chosen_disk.is_some() {
                    None
                } else if self.disks.iter().any(Disk::eligible) {
                    Some(Blocker::NoDiskChosen)
                } else {
                    Some(Blocker::NoEligibleDisk)
                }
            }
            Step::Identity => {
                let id = &self.identity;
                if !seed::valid_hostname(&id.hostname) {
                    Some(Blocker::HostnameInvalid)
                } else if !seed::valid_account_name(&id.user) {
                    Some(Blocker::UserInvalid)
                } else if id.password.is_empty() {
                    Some(Blocker::PasswordEmpty)
                } else if id.password != id.confirm {
                    Some(Blocker::PasswordMismatch)
                } else {
                    None
                }
            }
            Step::Install => None,
        }
    }

    pub fn can_advance(&self) -> bool {
        self.blocker().is_none()
    }

    /// Advance, or refuse and say why. Never advances past a blocker, so the
    /// button being insensitive is a rendering of this and not a second rule.
    pub fn advance(&mut self) -> Result<Step, Blocker> {
        if let Some(b) = self.blocker() {
            return Err(b);
        }
        self.step = match self.step {
            Step::Profile => Step::Disk,
            Step::Disk => Step::Identity,
            Step::Identity | Step::Install => Step::Install,
        };
        Ok(self.step)
    }

    /// Going back is always allowed, up to the point of no return.
    pub fn back(&mut self) -> Step {
        self.step = match self.step {
            Step::Profile | Step::Disk => Step::Profile,
            Step::Identity => Step::Disk,
            Step::Install => Step::Install,
        };
        self.step
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Verdict;
    use std::path::PathBuf;

    fn profile(id: &str, default: bool) -> Profile {
        Profile {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            composition: PathBuf::from(format!("{id}.toml")),
            default,
        }
    }

    fn disk(name: &str, verdict: Verdict) -> Disk {
        Disk {
            node: PathBuf::from("/dev").join(name),
            name: name.into(),
            model: "Test".into(),
            bytes: 64 << 30,
            removable: false,
            verdict,
        }
    }

    fn good_identity() -> Identity {
        Identity {
            hostname: "ur-box".into(),
            user: "sofar".into(),
            password: "hunter2".into(),
            confirm: "hunter2".into(),
        }
    }

    fn ready_at_identity() -> Wizard {
        let mut w = Wizard::with_profiles(vec![profile("desktop", true)]);
        w.set_disks(vec![disk("sda", Verdict::Eligible)]);
        assert!(w.choose_disk(0));
        w.step = Step::Identity;
        w
    }

    #[test]
    fn the_default_profile_is_preselected() {
        let w = Wizard::with_profiles(vec![profile("desktop", true), profile("server", false)]);
        assert_eq!(w.profile().unwrap().id, "desktop");
        assert!(w.can_advance());
    }

    #[test]
    fn an_index_with_no_default_leaves_the_step_blocked() {
        let w = Wizard::with_profiles(vec![profile("desktop", false)]);
        assert_eq!(w.blocker(), Some(Blocker::NoProfileChosen));
    }

    #[test]
    fn an_ineligible_disk_cannot_be_chosen() {
        let mut w = Wizard::with_profiles(vec![profile("desktop", true)]);
        w.set_disks(vec![
            disk("sda", Verdict::HasPartitions { count: 3 }),
            disk("sdb", Verdict::Eligible),
        ]);
        assert!(!w.choose_disk(0));
        assert_eq!(w.chosen_disk, None);
        assert!(w.choose_disk(1));
        assert_eq!(w.disk().unwrap().name, "sdb");
    }

    #[test]
    fn a_machine_with_no_eligible_disk_says_so_rather_than_saying_choose_one() {
        let mut w = Wizard::with_profiles(vec![profile("desktop", true)]);
        w.step = Step::Disk;
        w.set_disks(vec![disk("sda", Verdict::LiveMedium)]);
        assert_eq!(w.blocker(), Some(Blocker::NoEligibleDisk));
    }

    /// The refresh button is what makes this reachable: a disk is unplugged,
    /// or gains a partition table, between one scan and the next.
    #[test]
    fn a_rescan_drops_a_selection_that_is_no_longer_eligible() {
        let mut w = Wizard::with_profiles(vec![profile("desktop", true)]);
        w.set_disks(vec![disk("sda", Verdict::Eligible)]);
        assert!(w.choose_disk(0));
        w.set_disks(vec![disk("sda", Verdict::Mounted)]);
        assert_eq!(w.chosen_disk, None);
    }

    #[test]
    fn a_rescan_keeps_a_selection_that_survived_it() {
        let mut w = Wizard::with_profiles(vec![profile("desktop", true)]);
        w.set_disks(vec![
            disk("sda", Verdict::Eligible),
            disk("sdb", Verdict::Eligible),
        ]);
        assert!(w.choose_disk(1));
        w.set_disks(vec![disk("sdb", Verdict::Eligible)]);
        assert_eq!(w.disk().unwrap().name, "sdb");
    }

    #[test]
    fn identity_reports_the_first_thing_wrong_with_it() {
        let mut w = ready_at_identity();
        for (mutate, expect) in [
            (
                Box::new(|i: &mut Identity| i.hostname = "bad host".into())
                    as Box<dyn Fn(&mut Identity)>,
                Blocker::HostnameInvalid,
            ),
            (
                Box::new(|i: &mut Identity| i.user = "-bad".into()),
                Blocker::UserInvalid,
            ),
            (
                Box::new(|i: &mut Identity| {
                    i.password = String::new();
                    i.confirm = String::new();
                }),
                Blocker::PasswordEmpty,
            ),
            (
                Box::new(|i: &mut Identity| i.confirm = "typo".into()),
                Blocker::PasswordMismatch,
            ),
        ] {
            w.identity = good_identity();
            mutate(&mut w.identity);
            assert_eq!(w.blocker(), Some(expect));
        }
    }

    #[test]
    fn a_complete_identity_advances_to_install() {
        let mut w = ready_at_identity();
        w.identity = good_identity();
        assert_eq!(w.advance(), Ok(Step::Install));
    }

    #[test]
    fn advance_refuses_rather_than_skipping_a_blocker() {
        let mut w = ready_at_identity();
        w.identity = Identity::default();
        assert_eq!(w.advance(), Err(Blocker::HostnameInvalid));
        assert_eq!(w.step, Step::Identity);
    }

    #[test]
    fn every_blocker_renders_a_reason() {
        for b in [
            Blocker::NoProfileChosen,
            Blocker::NoDiskChosen,
            Blocker::NoEligibleDisk,
            Blocker::HostnameInvalid,
            Blocker::UserInvalid,
            Blocker::PasswordEmpty,
            Blocker::PasswordMismatch,
        ] {
            assert!(b.to_string().len() > 8, "{b:?}");
        }
    }

    /// There is no way back out of an install in progress; the design says so
    /// and this is where it is true.
    #[test]
    fn install_is_the_point_of_no_return() {
        let mut w = ready_at_identity();
        w.step = Step::Install;
        assert_eq!(w.back(), Step::Install);
        assert_eq!(w.advance(), Ok(Step::Install));
    }

    #[test]
    fn back_walks_the_steps_in_reverse() {
        let mut w = ready_at_identity();
        assert_eq!(w.back(), Step::Disk);
        assert_eq!(w.back(), Step::Profile);
        assert_eq!(w.back(), Step::Profile);
    }
}
