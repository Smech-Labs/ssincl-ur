# generic-cloud

A headless cloud disk image. Nothing about a particular instance is baked into
it: no user, no password, no ssh key, no hostname. Those arrive at first boot
from a config drive, which `instance-setup` reads before the network comes up
and pours into systemd credentials.

That is what makes the image generic -- one artifact serves every instance, and
the seed is the only thing that differs between them.

```
composition.toml     what to compose: repos, trust keys, packages, disk, boot chain
seed/user-data       the cloud-config document the instance reads
seed/meta-data       NoCloud (cidata) metadata, YAML
seed/meta_data.json  OpenStack (config-2) metadata, JSON -- same facts, other spelling
```

`seed/` is layout-neutral source, not a config drive. Whichever tool builds the
ISO arranges the documents into the layout the guest expects.

Two lines in `user-data` are not literal, and both are substituted at ISO-build
time: `@SSH_AUTHORIZED_KEY@` and `@REPO_BASE_URL@`. Both are quoted, because `@`
is a reserved indicator in YAML and a plain scalar may not begin with one.

The repository *URL* is a placeholder because it describes the network the guest
was booted on, not the seed: `urlinux-vm` asks libvirt for the network's gateway
(192.168.124.1 here), while the test boots under SLIRP where the host is
10.0.2.2. The trust *anchors* are deliberately literal. An anchor is a pin -- it
belongs in a document you can review, and a repository that rotates its root
should fail loudly rather than have the new one substituted in behind you.

## Posture

Root is locked and there is no autologin. If the seed provisions nobody, the
image has no way in. That is deliberate: an image that bakes an administrator
is not a generic cloud image, it is a shared credential.

The diagnosis channel is the serial console, which is why `[guest].cmdline`
here lists `console=ttyS0,115200` **last**. The kernel prints to every console
named, but `/dev/console` -- what PID 1 and every unit with
`StandardOutput=journal+console` writes to -- is the last one. Both
instance-setup units log that way precisely so a failed seed is visible from
outside. That cmdline is also written to `/etc/kernel/cmdline` in the image, so
`boot-manager update` restamps it into the BLS entry on the next kernel and the
setting is not lost at upgrade time.

## Build

```
cargo run -p pkg-cli --bin pkg -- compose \
    --composition=composition/generic-cloud/composition.toml \
    --output=/var/tmp/generic-cloud.qcow2
```

No `unshare -Ur` wrapper any more: `pkg compose` puts itself in a user
namespace as uid 0 before it does anything. Extraction needs real uid-0
semantics for `chown` and the setuid bits, and pkg-sandbox nests its own
namespace inside ours -- and forgetting the wrapper did not fail, it produced
an image whose whole `/usr` was owned by the invoking user and whose setuid
binaries were not setuid, which looks fine until it is booted.

Still never fakeroot. It makes `getuid()` report 0 while the process is
genuinely unprivileged, after which `unshare(CLONE_NEWUSER)` writes an
identity uid_map that the kernel refuses, and every prebake trigger dies at
spawn with EPERM.

Takes about 75s and produces a 4 GiB qcow2 (~900 MiB on disk).

## Run it as a libvirt VM

```
cargo run -p test-vm --bin urlinux-vm -- \
    --composition composition/generic-cloud \
    --image /var/tmp/generic-cloud.qcow2 \
    --name urlinux-cloud

virsh --connect qemu:///system start urlinux-cloud
virsh --connect qemu:///system console urlinux-cloud    # serial
virt-viewer --connect qemu:///system urlinux-cloud      # graphical (VNC)
virsh --connect qemu:///system domifaddr urlinux-cloud  # where to ssh
```

`urlinux-vm` substitutes `@SSH_AUTHORIZED_KEY@` in `seed/user-data` with your
public key (`--ssh-key`, default `~/.ssh/id_ed25519.pub`), builds the seed ISO,
gives the instance its **own copy** of the disk under
`/var/tmp/urlinux-vm/<name>/`, and defines the domain. The composed artifact is
never the disk libvirt boots -- a running guest writes to its disk, and what was
composed has to stay what was composed.

Re-running leaves an existing instance disk alone. `--replace-disk` overwrites
it, which destroys whatever that guest has done since it was created.

### Both consoles show everything; neither can be logged into

`console=ttyS0` in the cmdline makes `systemd-getty-generator` instantiate
`serial-getty@ttyS0.service`, so `virsh console` reaches a login prompt -- but
every account is locked (`passwd -S` reports `L` for both root and the seeded
user), because a seeded account gets an ssh key and no password. The consoles
are for watching the firmware, the sd-boot menu, the kernel and the
provisioning report. Getting *in* is ssh.

To make the console loggable-in, give the account a password hash in the seed.
`lock-passwd` defaults to true, so both keys are needed:

```yaml
    lock-passwd: false
    passwd: "$6$..."        # openssl passwd -6
```

Weigh it: this file is committed, so a hash here is a hash in git, and it
weakens the no-local-escalation posture the image exists to demonstrate.

## Validate it

`test-vm`'s `cloud_seed` test builds a seed from **these** documents with a
keypair generated per run, boots the image with it attached, and asserts that
the account, its key, its sudo grant and the hostname all arrived -- for both
the NoCloud (`cidata`) and OpenStack (`config-2`) layouts.

```
TEST_VM_CLOUD_IMAGE=/var/tmp/generic-cloud.qcow2 \
TEST_VM_FIRMWARE=/usr/share/edk2/ovmf/OVMF_CODE.fd \
cargo test -p test-vm --test cloud_seed -- --nocapture
```

About 14s per layout, most of it firmware and the sd-boot menu timeout. The
test reads `seed/user-data` and requires the `@SSH_AUTHORIZED_KEY@` placeholder
to be there: without it the test would be asserting against a key it did not
generate, which is the case it exists to exclude.

`HOSTNAME` and `ADMIN` in the test mirror this seed. Change the seed and the
test says so by name.

## Seed contents

`instance-setup` 0.3.0 implements `users`, `groups`, `ssh_authorized_keys`,
`hostname`/`fqdn`, per-user `sudo` and `repos`. `write_files`, `envar`,
`service`, `runcmd`, `fbootcmd`, `packages`, `package_upgrade` and
`wait-for-network` are recognised and reported as not implemented -- a seed
using them is warned about, not rejected. See `cloud-config(5)`.

There is no default sudo grant. An account gets escalation only when the seed
asks for it.

`repos` carries the trust anchor's **content**, where `pkg-repos.d(5)` takes a
path: a seed cannot name a file that does not exist on the target yet, so
instance-setup writes the bytes to `/etc/pkg/<name>.root.json` and puts that
path in the drop-in. A config drive is out-of-band with respect to the
repository URL, which is exactly what an anchor requires -- one fetched over the
URL it authenticates proves nothing.

## What a passing validation actually proves

Observed in the guest, both layouts: instance-setup finds the seed at ~3.2s by
`/dev/disk/by-label/<label>`, writes `userdb.user.operator`,
`userdb.group.operator`, `tmpfiles.extra` and `commands.json`, and runs
`hostnamectl`. systemd-userdb-load-credentials turns the first two into a user
record -- `getent passwd operator` answers with the seeded gecos and shell, and
the account exists nowhere in `/etc/passwd`. sshd accepts the seeded key.
`systemctl is-system-running` reports `running`, not `degraded`.

It also configures its own repositories: `/etc/pkg/repos.d/10-base.toml` and
`20-common.toml` with both trust anchors beside them, `pkg repo list` showing
Common above Base, and `pkg update` resolving over real HTTP against the seeded
anchors instead of reporting every package as held. Installing from them works
-- `pkg install htop` on a live instance fetches, verifies and records.

The instance also knows what it is made of: the image carries a package database
recording all 90 subpackages, and the `pkg` it ships reads it without being told
where to look. That is asserted twice on purpose -- once against
`--state-root /var/lib/pkg`, which is what compose wrote, and once against a
bare `pkg list`, which is what the shipped client defaults to. An image where
only the first answers boots and serves perfectly well while reporting that
nothing is installed, and has no baseline for `pkg upgrade` to diff against.

## Known gaps

- The root filesystem stays at its composed size. `systemd-repart` and
  `systemd-growfs-root` both ship in the image but neither is enabled and there
  is no `repart.d` config, so growing to fill a larger disk needs that wiring
  added. instance-setup deliberately does no disk fixing.
- `sshd.socket` and `sshd.service` are **both** preset-enabled and they
  `Conflicts=` each other, so which one serves is a per-boot coin flip
  (observed both ways). Harmless in effect -- ssh works either way -- but the
  openssh recipe should pick one.
- The administrator is a credential-backed user record, not an `/etc/passwd`
  entry, and the credentials live in `/run`. The unit carries no
  `ConditionFirstBoot`, so the seed is re-read on every boot -- which also means
  the seed has to stay attached for the account to keep existing.
- `runcmd` / `fbootcmd` are seeded into `/run/instance-setup/commands.json` and
  the commands unit runs, but instance-setup 0.2.0 reports the keyword as not
  implemented, so nothing is executed yet.
