# ceremony-usb

The stick the root key ceremony runs on ([`docs/design/trust.md`](../../../docs/design/trust.md),
"The ceremony"): an offline, console-only hybrid ISO. The medium is read-only and the
overlay's writable layer is RAM, so nothing typed at the ceremony survives a power-off.
There is no network stack configured, no firmware (so no wifi), no `pkg` and no ssh.

## The root password

The image's only account is root, and its password hash is never committed. Keep it in
a private file, made once:

```sh
umask 077; openssl passwd -6 > ~/.config/ceremony-usb.hash
```

## Build

From the top of the ur-project checkout, as an ordinary user (`pkg compose` sets up its
own user namespace). The first step writes a copy of the descriptor with the hash filled
in, outside the tree:

```sh
umask 077
sed "s|^# root_password_hash = .*|root_password_hash = \"$(cat ~/.config/ceremony-usb.hash)\"|" \
    root-ceremony/contrib/ceremony-usb/composition.toml > ~/ceremony-usb.toml
pkg compose --composition ~/ceremony-usb.toml --output ~/ceremony-usb.iso
rm -r ~/ceremony-usb.toml ~/ceremony-usb.staging ~/ceremony-usb.staging.iso
```

- Never put the hash in the tracked `composition.toml`. Built from that file unchanged,
  the image has a locked root and cannot be logged into.
- Without `--output` the ISO lands beside the descriptor.
- The build leaves a staging tree and a raw intermediate beside the ISO; the `rm`
  removes them with the filled-in copy. The staging tree's files are owned by the
  build's user namespace, so it may need `sudo rm -r`.
- Packages come from `ur-build.lan`, verified against
  `/etc/pkg/sandcastle-{base,common}.root.json`.
- It needs `mkfs.fat`, `mkfs.erofs`, `xorriso` and `mtools`. `mkfs.fat` is in
  `/usr/sbin`, which must be on `PATH`.
- About 30 seconds; the ISO is about 270 MiB.
- `--dry-run` resolves the package list without building anything.

## Try it in a VM

Boots it as the laptop will, UEFI from a USB stick. `-cpu host` matters: QEMU's default
CPU lacks x86-64-v2 and the image will not start on it.

```sh
qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -machine q35 \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/qemu/edk2-x86_64-code.fd \
    -drive file=$HOME/ceremony-usb.iso,format=raw,if=none,id=stick,readonly=on \
    -device qemu-xhci -device usb-storage,drive=stick -nic none
```

## Write it to a stick

Find the stick, then write the whole device (not a partition):

```sh
lsblk
sudo dd if=$HOME/ceremony-usb.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

## Log in

At the `login:` prompt on tty1, `root` with the password whose hash is in
`~/.config/ceremony-usb.hash`. Change it by rewriting that file and rebuilding.

## The other sticks

The ceremony uses three more, none of them this one:

| Stick | Holds |
| --- | --- |
| Backup A, Backup B | one FAT partition each, holding every repo's root key (below) |
| Transfer | public files only: `N.root.json` in and out, clerk public keys |

`parted` and `mkfs.vfat` are on the image to prepare them.

Each repo has its own root key, so a root signed for one repo never verifies as
the other's successor. Both live on both backup sticks, each with its own pair
of paper sheets:

| Repo | Key file on each backup stick | keyid |
| --- | --- | --- |
| Sandcastle-Base | `root-key.enc` | `bf94c2341aafa084` |
| Sandcastle-Common | `Common/root-key.enc` | `6a5eed5448fc9fe1` |

Up to root version 2 the Base key was the root key of both repos. Common moved
to its own at version 3 (2026-10-12): `init --usb /mnt/a/Common --usb
/mnt/b/Common` made the key, `sign --key /mnt/a/Common/root-key.enc
--root-key self` signed Common's `3.root.json` with it, and `cosign` with the
Base key and `--previous` added the handover signature.

## A clerk rotation (every six months)

See `docs/design/trust.md`, "Rotation". The root key stays the same, so each new
root is complete as soon as it is signed: there is no co-signing step. Needs a
`root-ceremony` with `clerk-new`'s `.pub` files (0.0.62 or later; 0.0.61 predates them).

On the build host, per repo (`Sandcastle-Base` shown):

```sh
sudo install -d -m 700 -o dispatch -g dispatch /var/lib/dispatcher/keys/next
sudo root-ceremony clerk-new --out /var/lib/dispatcher/keys/next/Sandcastle-Base.seed
N=$(ls /var/lib/dispatcher/repos/Sandcastle/Base/metadata/ | grep -c '^[0-9]*\.root\.json$')
mkdir -p /mnt/transfer/Base
cp /var/lib/dispatcher/repos/Sandcastle/Base/metadata/$N.root.json /mnt/transfer/Base/
cp /var/lib/dispatcher/keys/next/Sandcastle-Base.seed.pub /mnt/transfer/Base/clerk.pub
```

On the laptop, with a backup stick and the transfer stick mounted, each repo
signed with its own key from the table above (Base shown; Common uses
`Common/root-key.enc` and `/mnt/transfer/Common/`):

```sh
root-ceremony sign --key /mnt/a/root-key.enc --root /mnt/transfer/Base/$N.root.json \
    --clerk /mnt/transfer/Base/clerk.pub
root-ceremony check --key /mnt/b/root-key.enc      # exercise the other stick too
```

`sign` refuses a key that is not the repo's root key, so a mix-up stops before
anything is written.

**Do not advance the anchors afterwards.** `pkg-repo-sandcastle` and the images
keep shipping the root they ship now; clients walk forward to the new one.
An advanced anchor stops trusting every older clerk, and with it every
published package that clerk signed, on each system that installs it. `sign`
prints the same reminder. Advance an anchor only on a compromise or a
deliberate cut, from dispatch-tui.

`sign` writes `<N+1>.root.json` beside the old one and should report VERIFIES as
the successor of version N.

`sign` prints the SHA-256 of the `--root` file before it asks for `yes`. Compare
it with the one written down at the end of the last ceremony: the transfer
stick comes from the build host, and a ceremony after a suspected compromise is
exactly when that file cannot be trusted. Then write down the new one, on paper
kept with the sheets:

```sh
sha256sum /mnt/transfer/Base/$((N + 1)).root.json
```

`cosign` prints the SHA-256 of its `--previous` file the same way; compare
that too.

The first time, nothing is written down yet. Both only print the hash, so the
ceremony runs the same, and the tool's own checks still refuse a forged root:
a key the old root lists must have signed it, at `sign` when that key signs
and at `cosign` when it co-signs. In a root-key handover the incoming key
signs first and cannot check the old root, so `sign` says so and copies the
online keys from it unless `--clerk` names them. The outgoing key's `cosign`
is where a forged one is refused: it takes `--previous` always, shows the
same change table as `sign`, and refuses a new root carrying anything `sign`
would not have built from that predecessor. To have one for next time, write
down each repo's current root now, while the build host is trusted:

```sh
sudo sh -c 'cd /var/lib/dispatcher/repos/Sandcastle && for r in */; do
    n=$(ls "$r"metadata | grep -c "^[0-9]*\.root\.json$")
    sha256sum "$r"metadata/$n.root.json
done'
```

`sign` also prints the laptop's clock; check it against a watch before typing
`yes`. These checks need a `root-ceremony` from 2026-10-09 or later; `cosign`'s
change table and successor check need 0.0.105 or later.

Back on the build host, per repo: install the new seed over the live one
(`install -m 600 -o dispatch -g dispatch keys/next/<repo>.seed keys/<repo>.seed`),
`POST /api/v1/layout/reload-trust`, then `POST
/api/v1/layout/repos/<repo>/install-root` with the new root. Then add the new
clerk's `.pub` to every composition beside the older keys, and delete the
`next/` copy.
