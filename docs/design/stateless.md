# Stateless /etc

`/etc` belongs to the administrator. A freshly installed system has an empty
`/etc`, or one holding only the machine's identity, and every service still
starts, every login still works, and every lookup still resolves. A vendor
default lives in `/usr`, where an image update replaces it. A file in `/etc`
is an override that someone chose to write.

This is the model Clear Linux OS called "stateless" and shipped across its
whole package set from 2015. Clear is discontinued, but its packaging
repositories (`github.com/clearlinux-pkgs/<package>`) are the most complete
record of what this costs package by package. Each section below cites the
Clear patch or spec that solved the same problem, by
`clearlinux-pkgs/<package>/<file>`.

It replaces `etc-overlay-from-factory` in
[`distribution-principles.md`](distribution-principles.md). That principle got
the direction right (the system must work without `/etc`) and the mechanism
wrong: a tmpfiles `C` line copies a factory file into `/etc` once, on first
boot, and from then on the copy is frozen. A later `/usr` ships a new default
and the machine never sees it, edited or not. Every seeded file is a three-way
merge waiting to happen, which is the problem
[`atomic-update.md`](atomic-update.md) calls its highest-consequence unknown.
Stateless removes it at the source: nothing the vendor wrote is ever in `/etc`,
so an update has nothing there to merge.

## The rule

Nothing the distribution ships puts anything in `/etc`. Specifically, none of:

- a package payload path under `/etc` -- file, directory, or symlink;
- a tmpfiles.d line of any type (`C`, `L`, `f`, `w`, `d`, `D`, `z`, ...) whose
  path is under `/etc`;
- `/usr/share/factory/etc/`, which exists only to feed such lines;
- a unit, generator, or trigger that writes vendor content into `/etc`.

A program that needs configuration reads it from one of three places, in this
order of preference:

1. **Compiled-in defaults.** The best outcome: no file at all. When the vendor
   file only restates the program's built-in defaults, or is entirely
   commented out, delete it.
2. **The upstream vendor directory**, where upstream already has one:
   `/usr/lib/systemd/`, `/usr/lib/pam.d/`, `/usr/share/dbus-1/`,
   `/usr/share/polkit-1/`, `/usr/lib/sysctl.d/`, `/usr/lib/udev/`. Use the
   native path; don't invent a second one.
3. **`/usr/share/defaults/etc/<path>`**, mirroring the `/etc` path it stands
   in for. This is Clear's path, kept on purpose: it makes Clear's patches
   apply close to verbatim, and an admin can find the vendor copy of
   `/etc/foo/bar.conf` without looking it up.

Lookup is `/etc` first, then the vendor location. Whether the `/etc` file
**replaces** the vendor file or **layers over** it is the program's choice,
made upstream where possible. Both are fine. For a patched program, the
default is replacement: the admin's file is the whole configuration. That is
easy to explain, and it is what Clear converged on (see nsswitch below).

Deleting the override restores the vendor behaviour. That is the factory reset,
for one file or for all of `/etc`.

### What may be in /etc

Only things an administrator did, or a tool did on their behalf:

- files the admin wrote by hand;
- files a tool wrote at the admin's request: `hostnamectl` writes
  `/etc/hostname`, `timedatectl` writes `/etc/localtime`, `localectl` writes
  `/etc/locale.conf`, `passwd` writes `/etc/shadow`;
- the machine's identity, generated once on first boot: `/etc/machine-id`,
  the SSH host keys.

Directories in `/etc` are created by whatever writes the first file in them,
never shipped empty. Clear's systemd still shipped about fifteen empty `/etc`
directories (`clearlinux-pkgs/systemd/etc_files`). We do not.

### Caches go to /var

A generated file is never configuration, so it never lives in `/etc`, whatever
upstream's compiled-in path says. It moves to `/var/cache/<owner>/` and is
regenerated there: `ld.so.cache`, `locale-archive`, the CA store, any
`*.cache` a tool keeps under `/etc`. No exceptions. This needs a patch or a
build option in every case where upstream hard-codes `/etc`.

### Accounts are undecided

`passwd`, `group`, `shadow` and `gshadow` are the one place where this design
has not picked an answer. The two options:

- **Stay in `/etc`, written by `systemd-sysusers`** from the
  `/usr/lib/sysusers.d/` drops packages ship. This is today's behaviour. It
  counts as machine state: sysusers writes it at runtime from vendor
  declarations, the way `machine-id` is generated. The cost is that `/etc` is
  never empty on a running system.
- **Vendor accounts in `/usr`, admin accounts in `/etc`** -- Clear's answer.
  System accounts are rendered at build time into
  `/usr/share/defaults/etc/{passwd,group,shadow,gshadow}`
  (`clearlinux-pkgs/clr-systemd-config/clr-systemd-config.spec`, `%files
  data`), the `nss-altfiles` module serves them
  (`clearlinux-pkgs/nss-altfiles/nss-altfiles.spec`, `--datadir=/usr/share/defaults/etc`),
  `nsswitch.conf` reads `files altfiles`, and shadow's tools are patched to
  find an account in the alt file when they modify it
  (`clearlinux-pkgs/shadow/0008-Enable-stateless-usermod-command.patch`).
  `/etc/passwd` appears only when an admin runs `useradd`.

One fact that bears on the choice: `nss-systemd` already synthesizes `root`
and `nobody` when no file defines them, so a system with neither `/etc/passwd`
nor an alt file can still resolve both. Everything below is written to work
under either option. Where a section depends on the choice, it says so.

## Examples

Grouped by how much work they take. "Today" is the state of the Ur Project
package or recipe on 2026-10-18.

### Native: upstream already reads /usr

- **systemd units, presets, tmpfiles, sysusers, udev rules, sysctl.d,
  modules-load.d, binfmt.d, environment.d.** All live in `/usr/lib/` and take
  `/etc/` overrides by drop-in or same-name masking. This is the model the rest
  of this document copies.
- **os-release.** The spec has readers try `/etc/os-release`, then
  `/usr/lib/os-release`. The `L /etc/os-release` line in systemd's
  `tmpfiles.d/etc.conf` exists only for readers that skip the fallback. Drop
  the line; fix any reader that breaks.
- **dbus and dbus-broker.** `/usr/share/dbus-1/system.conf` is the vendor
  config, and it includes `/etc/dbus-1/system.d/` if that exists.
- **polkit.** Vendor rules in `/usr/share/polkit-1/rules.d/`, admin rules in
  `/etc/polkit-1/rules.d/`. The `d /etc/polkit-1/rules.d` tmpfiles line we ship
  today goes; polkit runs without the directory.
- **PAM stacks.** Linux-PAM reads `/usr/lib/pam.d/` when `/etc/pam.d/` lacks
  the service. Today: done. Our `linux-pam` installs its stack there
  (`0001-install-pam.d-vendor-stack.patch`), and the `systemd` recipe excludes
  systemd's competing `/usr/share/factory/etc/pam.d`. The `C! /etc/pam.d` line
  in systemd's `etc.conf` is still shipped and still copies it. Clear moved the
  dist dir to `/usr/share/pam.d`
  (`clearlinux-pkgs/Linux-PAM/0001-stateless-move-config-dist-dir.patch`); we
  don't need to.
- **localtime, hostname, machine-info.** Absent means UTC, the compiled-in
  fallback hostname, and no pretty name. Nothing to ship. systemd's
  `L /etc/localtime` line goes.
- **mtab.** libmount reads `/proc/self/mountinfo`. The `L+ /etc/mtab` symlink
  is for pre-libmount readers. Drop it and find out which ones are left.

### Build option: upstream supports it, we haven't asked

- **Linux-PAM module configs.** `/etc/security/*.conf` and `/etc/environment`.
  Clear sets `-Dvendordir=/usr/share/defaults/etc` and
  `-Dsconfigdir=/usr/share/defaults/etc/security`
  (`clearlinux-pkgs/Linux-PAM/Linux-PAM.spec`). We build `-Deconf=disabled`
  and set neither, and how far `vendordir` reaches without libeconf is
  unverified.
- **fontconfig.** `--sysconfdir=/usr/share/defaults` moves the whole tree.
  Clear then patches an `/etc/fonts/conf.d` include back in so admin
  overrides still load
  (`clearlinux-pkgs/fontconfig/0001-Include-stateless-configuration.patch`),
  so in practice this is option plus patch.
- **p11-kit.** `-Dtrust_paths=` names the source directories, so it can point
  at `/usr/share/ca-certs/` and the admin's `/etc/ca-certs/` directly.

### Patch: one reader, one fallback

The common case, and the one Clear wrote by the hundred. The patch is the
same every time: try `/etc/<path>`, and if it doesn't exist, try
`/usr/share/defaults/etc/<path>`.

- **openssh.** `sshd_config`
  (`clearlinux-pkgs/openssh/statelessconfig.patch`: falls back only when the
  path is the compiled-in default, so `-f` still means what it says),
  `moduli` (`clearlinux-pkgs/openssh/0002-Stateless-moduli.patch`), and the
  spec moves `ssh_config` and `sshd_config` into `/usr/share/defaults/ssh/`.
  Today we ship `etc/ssh/sshd_config`, `etc/ssh/moduli` and
  `etc/ssh/sshd_config.d` in the payload. systemd also drops
  `L /etc/ssh/sshd_config.d/20-systemd-userdb.conf` and
  `L$ /etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf`. Those become an
  `Include` from the vendor config into a vendor drop-in directory. Host keys
  stay in `/etc/ssh/` as machine identity.
- **bash and readline.** `SYS_PROFILE` and `SYS_BASHRC` point at
  `/usr/share/defaults/etc/` (`clearlinux-pkgs/bash/stateless.patch`), and
  readline falls back for `inputrc`
  (`clearlinux-pkgs/bash/0001-Support-stateless-inputrc-configuration.patch`).
  The vendor `profile` then sources `/etc/profile.d/*.sh` if any exist, plus a
  vendor `profile.d`. Today: `shell-defaults` ships `profile`, `bashrc`,
  `inputrc`, `shells`, `skel` and four `profile.d` snippets through
  `/usr/share/factory/etc` plus `C` lines. All of it moves.
- **shadow.** Clear compiled the `login.defs` defaults in
  (`clearlinux-pkgs/shadow/0005-Enable-stateless-login.patch`: `putdef_str`
  for `ENCRYPT_METHOD`, `SYS_UID_MIN`, `USERGROUPS_ENAB` and the rest) and
  moved `SKEL_DIR` to `/usr/share/defaults/skel`
  (`clearlinux-pkgs/shadow/0003-stateless-configs.patch`). The `usermod`
  alt-file patch belongs to the accounts decision and is needed only under
  Clear's option.
- **systemd's locale.conf and vconsole.conf.** localed and vconsole-setup read
  only `/etc`. Clear patched both to fall back
  (`clearlinux-pkgs/systemd/0031-add-stateless-for-locale-files-locale.conf-00-keyboa.patch`).
  Today systemd seeds both with `C!` lines from factory copies.
- **openssl.cnf.** Fall back to `/usr/share/defaults/ssl/openssl.cnf` when
  `OPENSSL_CONF` is unset and `/etc/ssl/openssl.cnf` is absent
  (`clearlinux-pkgs/openssl/0003-Use-OS-provided-copy-of-openssl.cnf-as-fallback.patch`).

### Delete: the file is only commentary

Example configs that restate built-in defaults, or ship every line commented
out. Clear deleted these in the spec rather than moving them. On this
workstation, `libvirt` alone ships 52 `/etc` paths. Whether they are all of
this kind is for the inventory (`STATELESS-INVENTORY.md`) to establish.

## The hard ones

### nsswitch.conf

glibc reads exactly one path, `_PATH_NSSWITCH_CONF`, and with no file it
falls back to a compiled-in table that predates every module this distribution
needs (`systemd`, `resolve`, `myhostname`). Nothing upstream reads a vendor
copy. Today systemd seeds `/etc/nsswitch.conf` with `C!` from
`/usr/share/factory/etc/nsswitch.conf`.

Clear's history is the useful part here, because they tried both semantics:

- **First: layer.** `clearlinux-pkgs/glibc/nsswitch-altfiles.patch` (2016)
  parsed both files and appended the vendor entries after the admin's, with
  "first entry per database wins". An empty `/etc/nsswitch.conf` then
  segfaulted `id` (`nsswitch-altfiles-bugfix.patch`, 2017), and the
  first-key-wins rule quietly changed the meaning of any file that listed a
  database twice.
- **Then: replace.** `clearlinux-pkgs/glibc/nsswitch.patch` (rebased onto the
  2.33 `nss_database.c` rewrite) opens `/etc/nsswitch.conf`, and if that fails
  it opens `/usr/share/defaults/etc/nsswitch.conf`. It also adds the vendor
  path to the file-change detection, so a running process notices an update.
  Both older patches are commented out in the current spec (`#Patch9`,
  `#Patch29`).

We carry the replace form. It is about ten lines against `nss/nss_database.c`.
The parts that need care are the change detection (the reload check must
watch both paths, and treat "the `/etc` file appeared" as a change) and making
sure static binaries built against our glibc get it too.

The vendor file's contents depend on the accounts decision. If accounts stay
in `/etc`: `passwd: files systemd`, `group: files systemd`,
`hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns`, matching
what systemd recommends. Under Clear's option, each account database gains
`altfiles`.

### The other nss_files databases

`hosts`, `services`, `protocols`, `rpc`, `networks`, `ethers`, `netgroup` and
the account files are all read by the same generic `nss/nss_files/files-XXX.c`
through one `DATAFILE` macro. Clear's `clearlinux-pkgs/glibc/stateless.patch`
is a single hunk there: when `/etc/<db>` fails to open, open
`/usr/share/defaults/etc/<db>`. That fixes every database at once, and is why
Clear's `services` and `protocols` (from iana-etc) and `rpc` (moved by the
glibc spec) could leave `/etc`.

Two consequences to decide on, not just copy:

- The same hunk applies to `passwd`, `group`, `shadow` and `gshadow`. Under
  Clear's accounts option that is wanted. If accounts stay in `/etc`, it is
  a second, unmanaged path to account data: a stray
  `/usr/share/defaults/etc/passwd` would start resolving users. Either
  exclude the account databases from the fallback in the patch, or ship none
  of those files and say so here. Prefer the exclusion. It fails closed.
- `/etc/hosts` with the fallback becomes a vendor file in `/usr`. With
  `myhostname` in nsswitch it can be omitted entirely: `localhost` and the
  machine's own name resolve without it. systemd's `f^ /etc/hosts` line goes
  either way.

`getusershell()` reads `/etc/shells` through a different path,
`misc/getusershell.c`, and needs its own fallback
(`clearlinux-pkgs/glibc/0001-misc-Support-fallback-stateless-shells-path-in-absen.patch`).

### /etc/shells: one file, many readers

The glibc fix above covers callers of `getusershell()`. Many don't call it:
they `fopen("/etc/shells")` themselves. Clear needed separate patches for
`pam_shells`
(`clearlinux-pkgs/Linux-PAM/0003-pam_shells-Support-a-stateless-configuration-by-defa.patch`),
and stateless patches appear for `accountsservice`, `gdm`, `lightdm`, `sddm`
and `xrdp`, each of which checks a user's shell against the list. This is the
general shape of the long tail. When a file has readers in many packages, the
fix is one patch per reader, and missing one fails as a refused login.
Inventory the readers before moving the file, not after.

### ld.so.cache

The dynamic loader reads `LD_SO_CACHE`, defined as `SYSCONFDIR "/ld.so.cache"`
in `sysdeps/generic/dl-cache.h`. `ldconfig` writes to the same macro. Moving
it is one define, shared by both, so the loader and the writer cannot
disagree: `clearlinux-pkgs/glibc/ld-so-cache-in-var.patch` sets it to
`/var/cache/ldconfig/ld.so.cache`, and `mkdir-ldconfig.patch` makes `ldconfig`
create the directory.

What makes this safe is that the cache only speeds things up. With no cache
the loader searches the trusted default directories, so a boot where `/var`
is not yet mounted is slower and still correct. The parts that need care:

- `ldconfig.service` and `systemd-sysusers.service` carry
  `ConditionNeedsUpdate=|/etc`. That condition compares `/usr`'s mtime with
  `/etc/.updated`, which the services write into `/etc`. On a stateless
  system both conditions move to `/var`. This is a systemd-side change, and
  without it the cache is never rebuilt after an image update.
- `/etc/ld.so.conf` and `ld.so.conf.d/`. With `usr-merged` and one libdir,
  nothing needs extra directories, so ship no `ld.so.conf` and let `ldconfig`
  treat its absence as empty. An admin who needs a path writes the file.
- Our glibc recipe already drops the install-time cache
  (`0002-drop-install-ldconfig-cache.patch`), and `/var/cache/ldconfig`
  exists on this host. Who creates it, and whether anything already writes
  there, is unverified.

### locale-archive

The same pattern, under `/usr/lib/locale/` rather than `/etc`. It is a
generated file in `/usr`, which `usr-immutable` forbids writing at runtime.
Clear moved it to `/var/cache/locale/locale-archive` in three places at once
(`clearlinux-pkgs/glibc/locale-var-cache.patch`: `loadarchive.c`, `locale.c`,
`locarchive.c`). Whether we generate an archive at all, rather than shipping
per-locale directories, is unverified. If we don't, there is nothing to move.

### resolv.conf

glibc's stub resolver reads `/etc/resolv.conf` and nothing else. With no file
it assumes a nameserver on `127.0.0.1`, and systemd-resolved listens on
`127.0.0.53`. Lookups through nsswitch (`resolve` module, over varlink)
don't care. Anything that does its own DNS does: Go binaries, musl static
binaries, `dig`, browsers with built-in resolvers, containers that bind-mount
the host's file.

systemd's answer is `L! /etc/resolv.conf -> ../run/systemd/resolve/stub-resolv.conf`,
a vendor symlink into `/etc`, so it is out. Clear kept a tmpfiles line here
(`clearlinux-pkgs/systemd/0004-Build-drop-pam-nsswitch-ship-legacy-tmpfiles-disable.patch`
adds `L+! /etc/resolv.conf`), which makes this the one case Clear left
unsolved. Options, none chosen:

- patch glibc's `_PATH_RESCONF` lookup to fall back to
  `/run/systemd/resolve/stub-resolv.conf`. This fixes glibc only; Go and musl
  still read `/etc/resolv.conf` directly;
- have resolved listen on `127.0.0.1:53` as well (`DNSStubListenerExtra=`),
  so the compiled-in default of every resolver reaches it with no file at
  all;
- treat `/etc/resolv.conf` as machine state owned by whichever network
  manager the admin enabled, written at runtime like `/etc/hostname`. Under
  this option the vendor writes nothing and a service the admin chose does.

The second covers the most readers for the least code. Open.

### CA trust

[`ca-trust.md`](ca-trust.md) already separates vendor anchors (`/usr`),
admin deltas (`/etc/ca-certs/`, empty by default) and the generated store
(`/var/lib/ca-trust/live/`). What remains are the two compatibility symlinks it
places in `/etc/ssl/` for OpenSSL's compiled-in paths. Under this rule they
are vendor content in `/etc`. Point OpenSSL's default certificate paths at the
store at build time instead. Clear's openssl patch defines
`CACHE_CERT_AREA "/var/cache/ca-certs"` in `include/internal/common.h` for
the same purpose. Then audit the other TLS stacks (GnuTLS
`--with-default-trust-store-*`, NSS, curl `--with-ca-bundle`, Go's and Rust's
hard-coded search lists) for which of them still need the symlinks.

### XDG config

`/etc/xdg/` is where autostart entries, menus and toolkit defaults land (25
packages in the inventory). The XDG base-directory spec already has the
fallback this needs: `XDG_CONFIG_DIRS` is a search list, so vendor files can
go to `/usr/share/xdg/` and the default list becomes
`/etc/xdg:/usr/share/xdg`, set in a vendor `environment.d` drop. **Order
matters.** The spec reads the list most-important first, and Clear's
`filesystem/profile.x86_64` put `/usr/share/xdg` ahead of `/etc/xdg`, so
vendor files beat admin ones. Don't copy that.

## Enforcement

- **`sysconfdir` stays `/etc`.** Most `/etc` payload comes from no recipe
  choice at all: the probe default `sysconfdir = "/etc"`
  (`autobuilder-core/contrib/factory/probes.toml`) reaches every autotools,
  cmake and meson build, and `make install` does the rest. Changing the default
  to `/usr/share/defaults/etc` is tempting and wrong. `sysconfdir` is also
  the path the program *reads*, so the admin's `/etc` override would stop
  working everywhere at once. Clear kept `--sysconfdir=/etc` almost everywhere
  and moved files in the spec, so the patched reader finds the vendor copy
  through its fallback. The same goes for an automatic classify move of
  `/etc/**`: moving a file without patching its reader silently drops the
  configuration. Each package is decided on its own.
- **Designer lint, then hard error.** A recipe whose payload has any path under
  `/etc`, or whose tmpfiles drops have any line targeting `/etc`, fails lint.
  The existing `/usr/etc` rule in `autobuilder-core/src/manifest_lint.rs` is the
  template. It starts as a warning, with the inventory as the burn-down list,
  and becomes an error once the first wave lands.
- **Classify.** `/usr/share/factory/etc/**` stops being a target. A recipe
  that still produces it fails the same lint.
- **Patch headers** cite this document's slug, per `patch-header-rationale`,
  so a future rebase knows why the fallback exists.

## Migration of a running system

Payload paths already migrate cleanly. [`install.md`](install.md)'s rule is
that an upgrade which stops shipping an `/etc` path removes the file if it is
unedited, and leaves and reports it if edited.

Seeded copies do not migrate. A file a tmpfiles `C` line wrote is unowned, and
`pkg` treats unowned as edited. The fix is a one-time comparison of each
formerly seeded path against the factory bytes the old package recorded:
identical means remove, different means leave and report. The fleet is two
machines, so a documented manual step is enough. It doesn't need to be a
feature.

## Relationship to atomic updates

[`atomic-update.md`](atomic-update.md) needs a three-way merge of old factory,
new factory and live file because the factory model put vendor bytes in `/etc`.
Under this rule there are no vendor bytes in `/etc`, so the merge disappears.
What remains is one report: for each `/etc` file, did the vendor default it
overrides change in this update? The previous generation's `/usr` is still in
the store, so both copies are at hand. That report is all that is left of the
`/etc` spike, and this document is why.

## Sequencing

1. This document and the principle in
   [`distribution-principles.md`](distribution-principles.md).
2. The inventory: every `/etc` path and tmpfiles line in the published repos,
   classified as delete, build option, patch, cache, accounts, or machine state.
3. The designer lint, as a warning.
4. The first wave, in the packages every image carries: glibc (nsswitch,
   nss_files, shells, ld.so.cache), systemd (`etc.conf`, locale and vconsole,
   `ConditionNeedsUpdate`), linux-pam, shadow, bash and readline,
   shell-defaults, openssh, openssl and ca-trust. Then our own crates:
   dispatcher's `C /etc/dispatcher/*.toml` seeding
   ([`deployment-layout.md`](deployment-layout.md)) is a violation we wrote.
5. The long tail, by inventory order. The lint becomes an error.
6. The accounts decision, which can land at any point. Only the alt-file
   patches and the nsswitch vendor file wait on it.
