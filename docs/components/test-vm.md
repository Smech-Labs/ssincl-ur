# test-vm

**Layer:** Test infrastructure
**Status:** RETIRED (2026-09-13) -- VM-based testing moved out of this repo, to `ur-test`.

> **This component is gone.** It was a qemu harness for kernel-touching
> integration tests: boot, serial capture, ssh exec, QMP snapshot/restore,
> cloud-init seed ISOs, libvirt domain rendering and the `ur-vm` CLI.
> Boot and functional testing of composed images now runs in the separate
> `ur-test` harness on test hosts, against images published to the image
> store; see [`../design/package-testing.md`](../design/package-testing.md)
> Part 2. Its last in-repo consumers -- `compose-disk`'s direct-kernel boot
> test and `compose-fhs`'s Fedora-guest install test -- were removed with it,
> and so was `test-vm-assets/`. The source remains in git history.
