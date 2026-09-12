# Atomic updates

[`install.md`](install.md) ends its atomicity section with "for real atomic
rollback, the answer is use slices". This document is the cash-out of that
sentence: what a slice-based system swaps, where the swapped thing lives, what
commits the swap, and what happens when the new one does not boot.

It is the runtime peer of the composition docs. [`images.md`](images.md)
specifies the descriptor, [`composition.md`](composition.md) the backends,
[`image-store.md`](image-store.md) where a composed artifact is published, and
[`bootable-images.md`](bootable-images.md) the facts a `type = "disk"`
composition gets wrong silently. Those cover producing an image. This one
covers a machine replacing the image it is running.

Nothing here is implemented. It exists so the work in
`compose-disk`, `boot-manager` and `pkg-cli` has one contract to agree with,
rather than three plausible designs discovered in three lanes.

## What "atomic" has to mean

`ARCHITECTURE.md` claims two atomicity units today -- "mount swap" for a slice,
"whole-image swap" for a disk image. Both are one sentence. The property they
name:

- **Atomic.** At every instant the machine is bootable, and what it boots is
  entirely one version. There is no interval in which a mix of old and new
  files is reachable, on disk or in a running namespace.
- **Rollback-capable.** The previous version stays bootable until the new one
  has proven itself, and proving is automatic rather than an operator noticing.

The second is the one that costs something. Atomicity alone is a rename;
rollback means keeping the old bytes, keeping a boot entry that reaches them,
and having a definition of "proven" the machine can evaluate without help.

## The unit is `/usr`, not the package

Per-package atomicity already exists and is already insufficient. `pkg-install`
renames each package's directory into `/var/lib/pkg/installed/`, and
[`install.md`](install.md) is explicit that this does not compose upward: the
database is transactional, but file-level install into `/usr` is "best-effort
with backup of replaced files". A transaction interrupted halfway leaves a
tree no closure ever described.

So the unit is the whole of `/usr`, delivered as one erofs, for reasons that
are all already decided elsewhere:

- It is what was tested. A closure is resolved, composed, prebaked and signed
  as one thing; shipping a subset ships a combination nobody built.
- It is one file with one hash. `image.json` records that hash and one Ed25519
  signature covers it ([`image-store.md`](image-store.md)).
- It is what `compose-slice` already builds: an immutable, signed, reproducible
  erofs from a closure, byte-identical across runs.
- It needs no new vocabulary for "which one". [`downgrades.md`](downgrades.md)
  establishes that current-ness in this project is a **named pointer**, never a
  computed maximum over a store. A system image is the same: a store of
  artifacts, and a pointer naming the one that boots. There is no version
  arithmetic here either, and so no epoch problem here either.

A running system therefore updates by replacing `/usr`. It does not run
`pkg upgrade`. `pkg upgrade` remains correct and supported on the FHS shape,
which is a different product with a different trade, stated as such in
`install.md`.

## Why the live shape cannot become this

`compose-disk` already composes and boots a read-only erofs root
(`RootShape::ReadOnlyErofs`): erofs + `live-init` in an initramfs + a writable
overlay + a persistence partition that grows onto the medium. It is immutable
and it works. It is **not** the substrate for atomic update, and cannot be
extended into one.

The whole root is one erofs under one overlay, so there is no sub-unit to
swap; replacing anything means replacing the root, and the root is what is
currently mounted. Two measured consequences of the same property, both found
by booting it rather than by reading it:

- `systemd-repart` cannot grow anything under an overlay root. It resolves its
  target from the block device backing `/`, an overlay has none, and it exits
  76 -- which its own unit counts as success. Silent.
- overlayfs refuses an upperdir that is itself on an overlay, so
  `boot-manager-modules.service` fails and the image has no `/lib/modules`.

The live shape stays what it is: an installation medium and a demonstration.
The updatable shape is the spec layout -- GPT + ESP + erofs `/usr` + writable
`/etc` and `/var` -- where `/usr` is a separate mount and can be a different
file on the next boot.

## Copy the kernel

The mechanism does not need inventing. `boot-manager` already does it, for
kernels:

- `linux-kernel-stable/data` ships the whole kernel as one erofs at
  `/usr/lib/kernels/<kver>.erofs`.
- `boot-manager update` imports it under `/var/lib/boot-manager/kernels/<kver>/`,
  puts the kernel on the ESP, and writes a boot entry per version.
- Which one boots is a pointer (`bootctl set-default`), not a comparison.

A versioned store, a per-version boot entry, and a named pointer. That is the
whole of what `/usr` needs, and `boot-manager` is its owner for the same reason
it owns the kernel store: it is the component that already reconciles "what is
on disk" with "what the firmware will pick".

### Generations

A **generation** is one bootable triple: a kernel, a `/usr` image, and a
cmdline. It is the unit the pointer names and the unit rollback reverts to.

The kernel and `/usr` are one unit because they cannot be separated. Modules
live inside the kernel erofs and are bound onto `/lib/modules`; a kernel paired
with a `/usr` from another build is exactly the mixed state atomicity forbids.
One generation, one entry, both halves or neither.

### Where the bytes live

A fourth partition, mounted at `/var/lib/boot-manager`, carrying a generic
Linux data type GUID and deliberately **not** a discoverable-partitions type --
the same reasoning `gpt.rs` already applies to the persistence partition, so
`gpt-auto-generator` does not mount it somewhere of its own choosing.

```
/var/lib/boot-manager/
  images/<build-id>.erofs      the /usr images. NOT regenerable.
  kernels/<kver>/              the existing kernel store. Regenerable.
  staging/                     downloads in flight
  generations.toml             id -> (kernel, image, cmdline), newest first
```

It is a separate filesystem from `/var` on purpose, and that is a real
constraint rather than tidiness. [`distribution-principles.md`](distribution-principles.md)
says `/var` is regenerable and that composition may wipe and rebuild it. The
previous `/usr` image is the one thing on the machine that cannot be
regenerated from anything else -- it *is* the rollback -- so it must not sit on
a filesystem the project reserves the right to erase. A separate partition
mounted over the path keeps the FHS-correct location and the durability claim
at the same time.

The kernel store is on the same partition and does not need to be: its source
is an erofs in `/usr`, so a wipe costs one `boot-manager update`. Only
`images/` is load-bearing.

### The ESP holds one UKI per generation

A generation is a UKI -- kernel, initrd and stub in one signed PE -- named
`$BOOT/EFI/Linux/<machine-id>-<gen-id>.efi`. systemd-boot discovers those
without any `loader/entries/` file, so a generation needs no second artifact
describing it.

The `/usr` image id rides **inside** the UKI, on the embedded cmdline, as
`usr.image=<build-id>`. That placement is forced, not stylistic: with Secure
Boot enabled `systemd-stub` ignores the cmdline the boot loader passes and uses
the embedded one, so anything the boot path must not be able to lie about has
to be baked in. It is also what makes dm-verity cheap later -- the root hash
goes in the same place, in the same signed object, with no new mechanism.

The 512 MiB `DEFAULT_ESP_BYTES` already in `gpt.rs` is sized for "several
kernels plus their initrds", which is what a handful of retained generations
is.

## The update transaction

The running system knows its own identity because the composition writes
`image.json` into the image at `/usr/lib/image.json`, inside the erofs and so
covered by its hash. It cannot drift from the thing it describes.

```
1. read $composition/index.json from the image store
2. fetch artifact + image.json + image.json.sig -> staging/
3. verify signature over image.json with the image key,
   then the artifact sha256 against the manifest's output entry
4. rename staging/<x> -> images/<build-id>.erofs
5. import the kernel that generation names (existing boot-manager path)
6. assemble the UKI, write it as <machine-id>-<gen-id>+3-0.efi
7. bootctl set-default <gen-id>          <- COMMIT POINT
8. reboot
```

Nothing before step 7 changes what the machine boots. A crash at any earlier
step leaves an unreferenced staged image that retention reaps, which is
deliberately the same failure shape as a crash before `latest` swaps in
[`image-store.md`](image-store.md): the cost of an interrupted update is disk,
never bootability.

The image key is distinct from every repo signing key, per `image-store.md`.
A machine that trusts a repo chain for packages does not thereby trust whoever
publishes images for it, and the reverse.

## Rollback is boot counting

The `+3-0` in the UKI's filename is systemd-boot's boot counter: tries left,
tries done. The boot loader decrements it before handing off, and entries with
no tries left sort below entries that still have some, so an image that fails
to boot three times stops being chosen without anything having to notice.
`systemd-bless-boot.service` renames the file to drop the counter once the boot
is good.

"Good" is `boot-complete.target` being reached. That target is worth setting
deliberately rather than accepting a default, because it decides what counts as
a working system: a machine that boots to a shell but whose network never comes
up should not bless itself if the product is a headless cloud image.

Manual rollback is `bootctl set-default` onto the previous generation, which is
still in the store and still on the ESP. Retention keeps N generations
(default 3: current, previous, staged) and never reaps the current one or the
one the rollback pointer names -- the same rule, and the same reason, as
`latest` never being reaped from the image store.

This is the whole reason the bootloader is the gate for this work. Boot
counting is free and already written; the alternative is a bespoke
count-and-demote mechanism in `boot-manager` that would be the second
implementation of a thing systemd ships. systemd currently builds
`-Dbootloader=disabled -Dukify=disabled -Dstub=disabled`, so none of it exists
yet, and `boot-manager update` already fails at `bootctl set-default` for
exactly that reason. That recipe change is the first dependency, not the last.

## What is not atomic

### `/etc`

The part that can invalidate the model, named here so a spike has something to
disprove.

Most of `/etc` needs no merge at all. `etc-overlay-from-factory` puts every
default in `/usr/share/factory/<path>` and has tmpfiles populate `/etc` only
when the file is absent, so on an unmodified system a new `/usr` brings a new
factory copy, tmpfiles does nothing, and the config the new version ships is
the config in force. The residue is files the operator edited.

For those, at update time: a three-way merge of the old factory copy, the new
factory copy and the live file. Unchanged locally -> take the new default.
Changed locally, default unchanged -> keep the local file. Both changed ->
**keep the local file and report it**, never auto-resolve; a silently merged
`sshd_config` is worse than a stale one.

The old factory copy is available because the previous `/usr` image is still in
the store. That is a second job the retention rule is doing, and a reason not
to reap aggressively.

`PATH-TO-COMPOSITIONS.md` schedules this as a throwaway spike in Phase 2A and
calls it the highest-consequence unknown. It still is. This section is the
model the spike tests; a failed spike changes this document.

### `/var`

Not rolled back. Ever.

`var-regenerable` makes this defensible for caches and generated state, but the
honest statement is broader: a rollback that reverted `/var` would destroy data
created between the update and the rollback, and a rollback that does not means
an older `/usr` can meet a `/var` a newer one wrote. Every image-based system
accepts this trade, and the reason is that the first failure is unrecoverable
and the second usually is not. Services that genuinely cannot tolerate it
document that, which the principle already requires of them.

### Additive slices

The MVP generation names the base `/usr` only. Additive slices mount read-only
over it after switch-root, which makes adding or removing one an atomic mount
swap -- the property `ARCHITECTURE.md`'s table already claims for slices -- but
puts them outside the boot-counting rollback. A machine that fails to boot
reverts its base and its kernel; its additive set is whatever it was.

Folding them into the generation means the UKI naming a set rather than one id,
and is worth doing only once there is a product that stacks slices in anger.

## What is deliberately not here

- **Delta transfer.** A generation is a whole erofs, currently around 1.2 GiB
  on disk for the live closure. `image-store.md` already rejects
  content-addressed sharing between builds for images, and chunked transfer is
  the same argument one layer out: worth revisiting when someone measures a
  real update cadence over a real link, not before.
- **dm-verity and measured boot.** Deferred at Stage 0 (Q5) of
  `PATH-TO-BOOTABLE-VM.md` and unchanged by this document. Verity changes the
  integrity claim -- the running `/usr` is measured rather than merely signed
  at rest -- and not the swap. The UKI already being per-generation is what
  makes it a later addition instead of a redesign.
- **GRUB.** systemd-boot only for MVP, per Stage 0 (Q3). Boot counting is a
  systemd-boot feature; a BIOS path needs its own answer for demotion and does
  not get one here.
- **An update server.** The image store is static files behind any web server
  and stays that way. The client fetches, verifies and decides; there is no
  session, no server-side state, and no protocol beyond HTTP and a signature.
- **Per-package update of an immutable system.** An immutable system updates by
  image. A system that wants per-package update composes to FHS.

## Dependencies, in order

1. **systemd-boot + ukify + stub packaged.** Recipe work; candidate already
   filed in designer closure `systemd-boot-20260801`. Everything below is
   blocked on it, including verifying any of the above in a VM.
2. **The spec disk layout** (`DiskImageComposer`: GPT + ESP + erofs `/usr` +
   writable `/etc` and `/var` + UKI), plus the boot-state partition above.
   Lane: `compose-disk/`. Currently scaffold; `gpt.rs` is the first real piece.
3. **The `/etc` merge spike.** Throwaway, early, and able to change this
   document. Lane: design.
4. **Generation store and pointer.** Lane: `boot-manager` (recipe), extending
   the kernel store it already keeps.
5. **Client.** `pkg system update` / `rollback` / `list`, one noun for one
   workflow, the way `pkg offline` is. Lane: `pkg-cli/`. Needs
   `compose-registry` to exist first: a machine cannot ask for "a newer build
   of the composition I am" until compositions are named and enumerable.

Acceptance is `PATH-TO-COMPOSITIONS.md` CHECKPOINT 5A, unchanged: a signed
image boots, an update swaps generations, and a forced-bad update rolls back
without a human.

## Glossary additions

`docs/glossary.md` is a shared file and is not edited by this document. Two
terms it will need:

- **generation** -- one bootable triple (kernel, `/usr` image, cmdline), named
  by one UKI on the ESP. The unit an atomic update swaps and a rollback
  reverts.
- **boot counting** -- systemd-boot's tries-left suffix on a boot entry
  filename, decremented per attempt and cleared by
  `systemd-bless-boot.service`. The mechanism by which a generation that does
  not boot stops being chosen.
