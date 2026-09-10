//! End-to-end: a composed cloud image provisions itself from a config drive.
//!
//! This is the acceptance test for three things at once, which is the point --
//! each has been proven alone and never together:
//!
//! - `pkg compose` emits a qcow2 that boots **itself** (OVMF -> sd-boot -> the
//!   seeded BLS entry -> systemd), with nothing handed to qemu but the disk and
//!   the seed.
//! - `instance-setup` finds the seed by filesystem label before the network is
//!   up and turns it into systemd credentials.
//! - `openssh`'s server subpackage takes the resulting user record -- the
//!   account, its shell, its home and its authorized key -- and lets the
//!   administrator in.
//!
//! The image under test has a **locked root and no baked authorized keys**, so
//! sshd answering as the seeded user is not a convenience: it is the assertion.
//! Nothing else could have created that account.
//!
//! The seed documents come from the composition `TEST_VM_COMPOSITION` names --
//! the ones the maintainer edits and the VM actually boots with, not a private
//! copy. Only the authorized key differs: the test generates a keypair per run
//! and substitutes it for the placeholder, because a key committed anywhere
//! would let this pass against an image that had it baked in, which is exactly
//! the failure being excluded.
//!
//! The repositories are no longer seeded at all: `pkg-repo-sandcastle` ships
//! the drop-ins and the trust anchors they name, so the chain is part of what
//! was composed. Those drop-ins name `ur-build.lan`, which resolves to an
//! address a SLIRP guest has no route to, so the test adds an `/etc/hosts`
//! alias after boot rather than rewriting the configuration it exists to
//! check.
//!
//! Gated twice, and inert unless both are set: `TEST_VM_CLOUD_IMAGE` names a
//! composed qcow2, `TEST_VM_COMPOSITION` the descriptor directory whose `seed/`
//! built it. Build one with:
//!
//! ```text
//! cargo run -p pkg-cli --bin pkg -- compose \
//!     --composition=<descriptor-dir>/composition.toml \
//!     --output=/var/tmp/generic-cloud.qcow2
//!
//! TEST_VM_CLOUD_IMAGE=/var/tmp/generic-cloud.qcow2 \
//! TEST_VM_COMPOSITION=<descriptor-dir> \
//! TEST_VM_FIRMWARE=/usr/share/edk2/ovmf/OVMF_CODE.fd \
//! cargo test -p test-vm --test cloud_seed -- --nocapture
//! ```
//!
//! `TEST_VM_FIRMWARE` is not optional in practice: these images boot through
//! systemd-boot, and SeaBIOS cannot load it.

use std::path::{Path, PathBuf};
use std::process::Command;

use test_vm::{ImageBoot, Layout, Seed, Vm};

const HOSTNAME: &str = "ur-cloud";
const ADMIN: &str = "operator";
/// The host, as a SLIRP guest sees it. `-netdev user` puts the guest on a
/// private 10.0.2.0/24 and maps the machine running qemu to 10.0.2.2. It has
/// no route to that machine's LAN address -- which is exactly what the name
/// the packaged repository drop-ins carry resolves to.
const SLIRP_HOST: &str = "10.0.2.2";

fn image() -> Option<PathBuf> {
    match std::env::var_os("TEST_VM_CLOUD_IMAGE").map(PathBuf::from) {
        Some(p) if p.exists() => Some(p),
        Some(p) => panic!("TEST_VM_CLOUD_IMAGE={} does not exist", p.display()),
        None => {
            eprintln!("skip: set TEST_VM_CLOUD_IMAGE to a composed qcow2");
            None
        }
    }
}

/// A fresh keypair, returned as (private key path, public key line).
fn keypair(dir: &Path) -> (PathBuf, String) {
    let key = dir.join("id_ed25519");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "cloud-seed-test", "-f"])
        .arg(&key)
        .output()
        .expect("spawn ssh-keygen");
    assert!(out.status.success(), "ssh-keygen: {:?}", out);
    let pubkey = std::fs::read_to_string(key.with_extension("pub"))
        .expect("read public key")
        .trim()
        .to_string();
    (key, pubkey)
}

/// The composition whose seed is under test. Named, never defaulted: the
/// descriptors live in the dispatcher's `compositions/` store rather than in
/// this repo, so there is no in-tree path that could stand in for the one the
/// maintainer actually edits -- and a private copy would prove only that the
/// test agrees with itself.
fn seed_dir() -> Option<PathBuf> {
    match std::env::var_os("TEST_VM_COMPOSITION").map(PathBuf::from) {
        Some(p) if p.join("seed").is_dir() => Some(p.join("seed")),
        Some(p) => panic!("TEST_VM_COMPOSITION={} holds no seed/", p.display()),
        None => {
            eprintln!("skip: set TEST_VM_COMPOSITION to a composition directory holding seed/");
            None
        }
    }
}

fn stdout(vm: &mut Vm, cmd: &str) -> String {
    let r = vm.exec(cmd).expect("ssh exec");
    assert_eq!(
        r.exit_code,
        0,
        "`{cmd}` exited {}: {}",
        r.exit_code,
        String::from_utf8_lossy(&r.stderr)
    );
    String::from_utf8_lossy(&r.stdout).trim().to_string()
}

/// The quoted values of every `<key> = "..."` line in a set of concatenated
/// repo drop-ins, in file order.
fn toml_strings(bodies: &str, key: &str) -> Vec<String> {
    bodies
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix(key))
        .filter(|r| r.trim_start().starts_with('='))
        .filter_map(|r| r.split('"').nth(1))
        .map(str::to_string)
        .collect()
}

/// Point every host the repo drop-ins name at the SLIRP gateway.
///
/// The packaged chain names `ur-build.lan`, which resolves to the build host's
/// LAN address -- and `-netdev user` gives the guest no route to it. The same
/// server answers on 10.0.2.2, on the same port and the same paths, so one
/// /etc/hosts line per name is the whole fix.
///
/// Deliberately not a rewrite of the drop-ins. Those are the composed
/// configuration under test, anchors included; a test that edits them before
/// asserting on them is asserting against something the image does not ship.
fn alias_repo_hosts(vm: &mut Vm, urls: &[String]) {
    let hosts = repo_hosts(urls);
    for host in &hosts {
        stdout(
            vm,
            &format!("sudo -n sh -c \"echo {SLIRP_HOST} {host} >> /etc/hosts\""),
        );
    }
    eprintln!("aliased to {SLIRP_HOST}: {hosts:?}");
}

/// The distinct hostnames a set of repo URLs name, port stripped, in order.
fn repo_hosts(urls: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for url in urls {
        let Some(rest) = url.split("//").nth(1) else {
            continue;
        };
        let host = rest.split('/').next().unwrap_or(rest);
        let host = host.split(':').next().unwrap_or(host);
        if !host.is_empty() && !hosts.iter().any(|h| h == host) {
            hosts.push(host.to_string());
        }
    }
    hosts
}

/// The two parsers above run against whatever the image happens to ship, so
/// they are the one part of this file that can be wrong without a VM to say
/// so. These run on every `cargo test -p test-vm`, gates or no gates.
#[test]
fn drop_in_values_are_read_by_key_and_not_by_position() {
    let bodies = concat!(
        "# a comment mentioning name = \"decoy\"\n",
        "name = \"Sandcastle-Base\"\n",
        "url = \"http://ur-build.lan/Sandcastle/Base\"\n",
        "tuf_root = \"/etc/pkg/sandcastle-base.root.json\"\n",
        "priority = 10\n",
        "  name = \"Sandcastle-Common\"\n",
        "url = \"http://ur-build.lan:8082/Sandcastle/Common\"\n",
        "tuf_root = \"/etc/pkg/sandcastle-common.root.json\"\n",
        "consumes = [\"Sandcastle-Base\"]\n",
    );
    assert_eq!(
        toml_strings(bodies, "name"),
        ["Sandcastle-Base", "Sandcastle-Common"]
    );
    assert_eq!(
        toml_strings(bodies, "tuf_root"),
        [
            "/etc/pkg/sandcastle-base.root.json",
            "/etc/pkg/sandcastle-common.root.json"
        ]
    );
    // `name` must not also answer for `[[name]]`-shaped neighbours: the key is
    // matched with its `=`, so `consumes` and the comment contribute nothing.
    assert_eq!(toml_strings(bodies, "consumes"), ["Sandcastle-Base"]);
}

#[test]
fn one_alias_per_host_however_many_repos_name_it() {
    let urls: Vec<String> = toml_strings(
        "url = \"http://ur-build.lan/Sandcastle/Base\"\n\
         url = \"http://ur-build.lan:8082/Sandcastle/Common\"\n\
         url = \"http://other.lan/X\"\n",
        "url",
    );
    // Deduplicated and port-stripped: two /etc/hosts lines for one name would
    // be harmless, but a `ur-build.lan:8082` line is not a hostname at all.
    assert_eq!(repo_hosts(&urls), ["ur-build.lan", "other.lan"]);
}

/// Boot `image` with a seed in `layout` and assert the guest provisioned
/// itself from it.
fn provisions_from(layout: Layout) {
    let Some(image) = image() else { return };
    let Some(seed_dir) = seed_dir() else { return };

    let dir = tempfile::tempdir().expect("temp dir");
    let (key, pubkey) = keypair(dir.path());
    let seed_iso = dir.path().join("seed.iso");
    let mut seed = Seed::from_dir(&seed_dir, layout).expect("read the composition's seed");
    // The seed is the maintainer's to edit, so check up front that it still
    // describes what the assertions below look for. Failing here says "the
    // seed and the test drifted"; failing thirty lines down says "hostname is
    // wrong", which is a much longer walk to the same conclusion.
    let doc = seed.user_data.clone().unwrap_or_default();
    for expected in [format!("hostname: {HOSTNAME}"), format!("name: {ADMIN}")] {
        assert!(
            doc.contains(&expected),
            "{} no longer says {expected:?}; update the consts in this test to match",
            seed_dir.display()
        );
    }
    assert!(
        seed.substitute_ssh_key(&pubkey),
        "the seed carries no {} placeholder, so this test would be asserting \
         against a key it did not generate -- which is exactly the case it \
         exists to exclude",
        test_vm::seed::SSH_KEY_PLACEHOLDER
    );
    // Not asserted, unlike the key above. A seed that carries no
    // @REPO_BASE_URL@ is the current shape rather than drift: the repositories
    // moved out of the seed and into pkg-repo-sandcastle. It is still
    // substituted when present, because an unsubstituted placeholder on the
    // config drive is a broken repository rather than an absent one, and
    // reaching the packaged URL from SLIRP is handled after boot instead --
    // see `alias_repo_hosts`.
    seed.substitute_repo_base_url(&format!("http://{SLIRP_HOST}"));
    seed.write_iso(&seed_iso).expect("write seed iso");

    let firmware = std::env::var_os("TEST_VM_FIRMWARE").map(PathBuf::from);
    let mut vm = test_vm::boot_image(ImageBoot {
        disk_image: &image,
        seed_iso: Some(&seed_iso),
        firmware: firmware.as_deref(),
        ssh_user: Some(ADMIN),
        ssh_key: Some(&key),
        ssh_timeout: None,
    })
    .unwrap_or_else(|e| panic!("boot with a {} seed: {e}", layout.label()));

    // Reaching here already proves the chain: the image booted itself, found
    // the seed, created the account and installed its key, and sshd accepted
    // it. The rest is about *what* it provisioned.
    assert_eq!(stdout(&mut vm, "id -un"), ADMIN);
    // `uname -n`, not `hostname(1)`: that binary comes from net-tools and this
    // closure has no reason to carry it. Both halves are checked because
    // instance-setup deliberately does both -- the file alone would take
    // effect only on the next boot, the live setting alone would leave nothing
    // behind.
    assert_eq!(stdout(&mut vm, "uname -n"), HOSTNAME);
    assert_eq!(stdout(&mut vm, "cat /etc/hostname"), HOSTNAME);

    // The user record, not just the login: the account's shell and gecos come
    // from the seed through userdb, so a login that worked with the wrong
    // shell would mean the record was ignored and something else let us in.
    let passwd = stdout(&mut vm, &format!("getent passwd {ADMIN}"));
    assert!(passwd.contains("/bin/bash"), "{passwd}");
    assert!(passwd.contains("Cloud Operator"), "{passwd}");

    // Escalation, which the seed had to ask for. `-n` so a prompt fails rather
    // than hangs.
    assert_eq!(stdout(&mut vm, "sudo -n id -un"), "root");

    // The posture: root is locked. `L` (or `LK`) in field 2 of passwd -S.
    let root = stdout(&mut vm, "sudo -n passwd -S root");
    let state = root.split_whitespace().nth(1).unwrap_or_default().to_string();
    assert!(state.starts_with('L'), "root is not locked: {root}");

    // The units that did the work, by name, so a pass says which mechanism ran.
    assert_eq!(
        stdout(&mut vm, "systemctl is-active instance-setup-pre-network.service"),
        "active"
    );
    assert_eq!(
        stdout(&mut vm, "systemctl is-active systemd-userdb-load-credentials.service"),
        "active"
    );
    // Which sshd serves is decided, not observed. openssh ships
    // 50-openssh.preset naming all three of its installable units, because
    // sshd.service and sshd.socket both carry [Install] and Conflicts= each
    // other: with no rule, systemd's fallback policy enabled both and which
    // one won was a per-boot race (seen both ways). Asserting the live one
    // alone would still pass under that race half the time, so the enablement
    // is checked too -- that is the part the preset actually decides.
    let listener = stdout(
        &mut vm,
        "for u in sshd.service sshd.socket; do \
           echo \"$u $(systemctl is-active $u) $(systemctl is-enabled $u)\"; done",
    );
    assert!(
        listener.contains("sshd.service active enabled"),
        "sshd.service is not the enabled, running listener:\n{listener}"
    );
    assert!(
        listener.contains("sshd.socket inactive disabled"),
        "sshd.socket is still enabled, so the listener is a per-boot race \
         again -- check that 50-openssh.preset survived into the image:\n{listener}"
    );

    // The credentials themselves, which is where a half-working seed shows up:
    // instance-setup writes a user record per account into the credstore.
    // Through sudo: the credstore is 0700 root-owned, which is the point of it.
    let creds = stdout(&mut vm, "sudo -n ls /run/credstore/");
    assert!(
        creds.contains(&format!("userdb.user.{ADMIN}")),
        "no user record in the credstore: {creds}"
    );

    // The image knows what it is made of. Files alone are not packages: an
    // image composed without a state DB boots fine, serves ssh, and then
    // reports an empty system to its own `pkg` -- with no baseline, `upgrade`
    // has nothing to diff against and the instance cannot update itself. That
    // is what this asserts, and it is not hypothetical: the disk backend
    // shipped without it until 2026-08-11.
    //
    // Through sudo because the state root is root-owned, and against the state
    // root by name, so this asserts what compose wrote rather than whatever the
    // packaged client happens to default to.
    let listed = stdout(&mut vm, "sudo -n pkg --state-root /var/lib/pkg list | wc -l");
    let count: usize = listed.parse().unwrap_or(0);
    assert!(count > 50, "the image's package database has {count} entries");
    let names = stdout(&mut vm, "sudo -n pkg --state-root /var/lib/pkg list");
    for want in ["instance-setup/bin", "openssh/server", "linux-kernel-stable/boot"] {
        assert!(names.contains(want), "{want} is installed but not recorded");
    }

    // And that the client the image SHIPS finds them without being told where
    // to look. This is the other half of the state-root flag day: composing at
    // /var/lib/pkg is only useful if the packaged `pkg` reads it there. A
    // client built before the swap still defaults to /var/lib/urlinux, boots
    // happily, and reports an empty system.
    let default_count: usize = stdout(&mut vm, "sudo -n pkg list | wc -l")
        .parse()
        .unwrap_or(0);
    assert_eq!(
        default_count, count,
        "the packaged `pkg` ({}) does not read /var/lib/pkg by default -- it \
         predates the state-root swap and needs rebuilding through designer. \
         The image's database is fine: `pkg --state-root /var/lib/pkg list` \
         shows {count} packages.",
        stdout(&mut vm, "pkg --version")
    );

    // The repositories, and the trust anchors that make them usable. This is
    // the difference between an instance that can update itself and one that
    // boots with a complete database and no way to ever change it: with no
    // repo in the chain, `pkg update` holds every package it has.
    //
    // Nothing below is asserted by filename. The chain used to come from the
    // seed, which named its drop-ins after the repos it was given (`Base` ->
    // 10-base.toml); it comes from pkg-repo-sandcastle now, which ships
    // 10-sandcastle-base.toml and 20-sandcastle-common.toml. Which mechanism
    // supplied it is not this test's business. That every drop-in names an
    // anchor, that every anchor is a real TUF root, and that pkg loads the
    // whole set, is.
    let dropins = stdout(&mut vm, "sudo -n sh -c \"cat /etc/pkg/repos.d/*.toml\"");
    let names = toml_strings(&dropins, "name");
    assert!(
        !names.is_empty(),
        "no repo configured in /etc/pkg/repos.d, so this instance cannot \
         update itself:\n{}",
        stdout(&mut vm, "sudo -n ls -la /etc/pkg/repos.d/")
    );
    // The anchors' bytes, not just their names: a truncated or mangled anchor
    // fails later, at fetch time, as something that reads like a network fault.
    let anchors = toml_strings(&dropins, "tuf_root");
    assert_eq!(
        anchors.len(),
        names.len(),
        "{} repos but {} tuf_root lines: a repo without an anchor is one pkg \
         will refuse to load:\n{dropins}",
        names.len(),
        anchors.len()
    );
    for anchor in &anchors {
        let body = stdout(&mut vm, &format!("sudo -n cat {anchor}"));
        assert!(
            body.contains("\"_type\":\"root\"") && body.contains("\"signatures\""),
            "{anchor} is not a TUF root: {body}"
        );
    }

    // And that pkg agrees the chain is real. `pkg repo list` reads and
    // validates every drop-in -- a dangling consumes edge, a duplicate name or
    // a url without an anchor is a load-time error that refuses the command
    // outright, so a zero exit here means the whole set loaded, not just that
    // files exist.
    let repos = stdout(&mut vm, "sudo -n pkg repo list");
    for want in &names {
        assert!(repos.contains(want.as_str()), "pkg does not see {want}: {repos}");
    }
    eprintln!("[{}] repos:\n{repos}", layout.label());

    alias_repo_hosts(&mut vm, &toml_strings(&dropins, "url"));

    // The end of the thread this whole item was pulled for: resolve against the
    // configured repositories over real HTTP, verifying back to the anchors
    // above. Before this, every one of the image's packages came back "held
    // (no repo in the chain pins these)".
    let update = stdout(&mut vm, "sudo -n pkg update 2>&1");
    assert!(
        !update.contains("no repo in the chain pins these"),
        "the instance still has no usable repository:\n{update}"
    );
    eprintln!("[{}] update: {}", layout.label(), update.lines().last().unwrap_or(""));

    // Not an assertion: a failed unit that does not break provisioning is
    // still worth seeing in the log of a passing run.
    let health = stdout(&mut vm, "systemctl is-system-running || true");
    eprintln!("[{}] system state: {health}", layout.label());
    if health != "running" {
        eprintln!(
            "[{}] failed units:\n{}",
            layout.label(),
            stdout(&mut vm, "systemctl --failed --no-legend || true")
        );
    }

    // The console carried the provisioning story, which is the only channel a
    // locked-root instance has when the seed fails.
    //
    // A guest can pass every check above and still fail this one, and that is
    // worth failing over: it means the console ordering is wrong (the last
    // `console=` on the cmdline is what /dev/console resolves to), so the one
    // channel a locked-root instance has for reporting a *failed* seed carries
    // kmsg and nothing else.
    let console = vm.console_text();
    let said: Vec<&str> = console
        .lines()
        .filter(|l| l.contains("instance-setup:"))
        .collect();
    assert!(
        !said.is_empty(),
        "instance-setup said nothing on the console ({} bytes captured); \
         check that ttyS0 is the LAST console= on the kernel cmdline",
        console.len()
    );
    eprintln!("[{}] {}", layout.label(), said.join("\n"));

    vm.shutdown().expect("shutdown");
}

/// NoCloud (`cidata`) -- what local libvirt tooling emits, and the layout a
/// developer will reach for first.
#[test]
fn provisions_from_a_nocloud_seed() {
    provisions_from(Layout::NoCloud);
}

/// OpenStack (`config-2`) -- the same image and the same assertions off a
/// different layout, so a passing NoCloud run cannot hide a datasource that
/// only ever looks in one place.
#[test]
fn provisions_from_an_openstack_config_drive() {
    provisions_from(Layout::OpenStack);
}
