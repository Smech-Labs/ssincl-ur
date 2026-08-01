#!/bin/bash
# Drive the urlinux-disk VM's serial console non-interactively.
#
# `virsh console` needs a controlling TTY, which a script does not have, and
# the pty behind it is qemu-owned so it cannot simply be cat'd. socat gives
# virsh a pty of its own; starting the domain paused and resuming only once we
# are attached means nothing is missed between power-on and the first message.
#
#   vm-console.sh boot [seconds]     cold boot, capture the whole boot
#   vm-console.sh run  <cmd> [secs]  attach to a running VM, type <cmd>, capture
#
# Output goes to stdout and to $LOG.
set -u
export LIBVIRT_DEFAULT_URI=qemu:///system
DOMAIN=${DOMAIN:-urlinux-disk}
LOG=${LOG:-/var/tmp/urlinux-disk/console.log}

attach() { # $1 = seconds, stdin = what to type
    # Hold stdin open for the whole window: socat exits the moment it sees EOF,
    # which would end the capture before the guest has said anything.
    { cat; sleep "$1"; } |
        timeout "$1" socat - "EXEC:virsh console $DOMAIN --force,pty,setsid,ctty" \
            2>&1 | tee "$LOG"
}

case "${1:-boot}" in
boot)
    secs=${2:-90}
    virsh destroy "$DOMAIN" 2>/dev/null
    virsh start --paused "$DOMAIN" || exit 1
    # Resume once socat has the console; the sleep is the handoff.
    ( sleep 3; virsh resume "$DOMAIN" ) &
    printf '\n' | attach "$secs"
    ;;
run)
    cmd=${2:?usage: vm-console.sh run <cmd> [seconds]}
    secs=${3:-45}
    # Give socat time to connect before typing, or the command is written into
    # a console nobody is holding yet. A leading newline wakes the getty; the
    # trailing one submits the command.
    { sleep 3; printf '\n'; sleep 1; printf '%s\n' "$cmd"; } | attach "$secs"
    ;;
*)
    echo "usage: $0 {boot [secs] | run <cmd> [secs]}" >&2
    exit 2
    ;;
esac
