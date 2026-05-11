# test-vm-assets

Build assets consumed by `test-vm`: bootable qcow2 base images plus the matching ssh keypair, used by the kernel-touching integration tests in `pkg-sandbox`, `pkg-gc`, `pkg-install`, `compose-fhs`, `compose-disk`, and `triggers-runner`.

This is a **build-asset component**, not a Cargo crate. The generic shape and lifecycle for build-asset components live in [`../docs/design/build-assets.md`](../docs/design/build-assets.md). The concrete consumer contract for this component (env vars, image content, performance budgets, acceptance criteria) lives in [`../test-vm/BASE_IMAGE_FIXTURE_BRIEF.md`](../test-vm/BASE_IMAGE_FIXTURE_BRIEF.md).

## Layout

```
test-vm-assets/
  STATUS.toml          per docs/design/status.md
  README.md            (this file)
  hashes.toml          pinned sha256 + size for every artifact
  recipes/             one file or dir per artifact
  scripts/
    build.sh           entry point: ./scripts/build.sh <name>
    verify.sh          check hash against hashes.toml
  keys/                test-only ed25519 keypair for the harness
  out/                 gitignored; build outputs land here
```

## Artifact list

| Name                  | Format | Status         | Notes                                                       |
|-----------------------|--------|----------------|-------------------------------------------------------------|
| fedora-x86_64-qcow2   | qcow2  | implementation | Boots; sshd-ready ~9 s on KVM; reproducibility not yet met. |
| fedora-aarch64-qcow2  | qcow2  | not started    | Second milestone.                                           |

## Building

```
./scripts/build.sh fedora-x86_64-qcow2
./scripts/verify.sh fedora-x86_64-qcow2
```

Outputs land in `out/` (gitignored). Recipes and `hashes.toml` are committed; binaries are not.

The build must be deterministic: same recipe + same inputs -> byte-identical qcow2 output. See [`../docs/design/build-assets.md`](../docs/design/build-assets.md) for the reproducibility discipline.

## Consuming

`test-vm` reads the following env vars in `boot()`:

| Env var               | Meaning                                                   |
|-----------------------|-----------------------------------------------------------|
| `TEST_VM_BASE_IMAGE`  | path to the qcow2 base image                              |
| `TEST_VM_SSH_KEY`     | path to the harness's private ssh key                     |
| `TEST_VM_ARCH`        | `x86_64` (default) or `aarch64`                           |
| `TEST_VM_FIRMWARE`    | path to UEFI firmware; required when arch is `aarch64`    |
| `TEST_VM_SSH_USER`    | ssh user inside the guest (default `root`)                |

Typical invocation once the fixture is built:

```
export TEST_VM_BASE_IMAGE=$(pwd)/out/fedora-x86_64.qcow2
export TEST_VM_SSH_KEY=$(pwd)/keys/id_ed25519
cargo test -p test-vm --test integration -- --include-ignored
```

## Keys

The ed25519 keypair under `keys/` is **test-only**: its public key is baked into the image's `authorized_keys` at build time, and the matching private key is checked in so the harness can talk to the image. Never reuse this keypair for anything else.

## See also

- [`../test-vm/BASE_IMAGE_FIXTURE_BRIEF.md`](../test-vm/BASE_IMAGE_FIXTURE_BRIEF.md) -- the consumer contract.
- [`../docs/design/build-assets.md`](../docs/design/build-assets.md) -- generic build-asset lifecycle.
- [`../docs/components/test-vm.md`](../docs/components/test-vm.md) -- the test-vm spec.
- [`../test-vm/src/vm.rs`](../test-vm/src/vm.rs), [`../test-vm/src/qemu.rs`](../test-vm/src/qemu.rs) -- the consumer's authoritative behavior.
