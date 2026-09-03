# Brief: test-vm base-image fixture

## Goal

Produce a bootable, sshd-equipped qcow2 image (preferably an x86_64 +
aarch64 pair) that test-vm's `boot()` can drive end-to-end, plus the
matching private ssh key. Once this lands, the test-vm crate's
currently-deferred env-var-gated integration test can run in CI, and
the kernel-touching test suites (`pkg-sandbox`, `pkg-gc`,
`pkg-install`, `compose-fhs`, `compose-disk`, `triggers-runner`) get
their qemu harness.

## Why this is its own workstream

test-vm (the crate) is feature-complete against the spec at
`docs/components/test-vm.md`. Every method on `Vm` is wired; 76 unit
+ integration tests cover the codec, cmdline, retry, and resolver
logic. The remaining gap is purely a fixture: there is no base image
for the integration test to talk to. Building that fixture is a
distinct skill set (image building, distro packaging, key
management) and a distinct artifact lifecycle (CI-distributed binary
blobs, not Rust crates), so it lives outside the test-vm crate.

## Consumer contract

test-vm reads its environment in `boot()`. See
`test-vm/src/vm.rs` (the `resolve_*` helpers) for the authoritative
implementation. The fixture must satisfy:

| Env var               | Meaning                                                              | Default                                  |
|-----------------------|----------------------------------------------------------------------|------------------------------------------|
| `TEST_VM_ARCH`        | `x86_64` or `aarch64`                                                | `x86_64`                                 |
| `TEST_VM_FIRMWARE`    | path to UEFI firmware; required when `TEST_VM_ARCH=aarch64`          | (none -- error if aarch64 + unset)       |
| `TEST_VM_SSH_KEY`     | path to the harness's private ssh key                                | `~/.ssh/test-vm-id_ed25519`              |
| `TEST_VM_SSH_USER`    | ssh user inside the guest                                            | `root`                                   |

The qemu cmdline (see `test-vm/src/qemu.rs::argv`) imposes:

- guest port 22 is hostfwd'd to a random localhost port (user-mode
  networking via `slirp`)
- base image is mounted with `snapshot=on`; writes go to a temp
  overlay so the base image stays byte-identical across runs
- QMP runs over a unix socket; the harness uses HMP `savevm` /
  `loadvm` (wrapped in `human-monitor-command`) for snapshot /
  restore

The image MUST:

- run sshd on boot, listening on tcp/22 inside the guest
- accept the harness public key in `~<TEST_VM_SSH_USER>/.ssh/authorized_keys`
  (permissions 0600 + 0700 on `.ssh`)
- be in qcow2 format (raw images do not support internal snapshots)
- reach sshd-ready inside the harness's 60s budget (under TCG too,
  for cross-arch testing)

## Acceptance criteria

- [ ] x86_64 qcow2 boots under KVM and TCG; sshd reachable within
      30s under KVM, 60s under TCG
- [ ] aarch64 qcow2 boots under TCG (KVM-on-aarch64 hardware
      optional); sshd reachable within 90s under TCG
- [ ] An env-var-gated integration test in `test-vm/tests/` (see
      the stub below) passes: `boot -> exec("uname -a") -> snapshot
      -> exec(touch) -> restore -> verify restore wiped the touch
      -> shutdown`
- [ ] qemu HMP `loadvm` restore completes in **under 1 second**.
      This is the spec's performance gate -- it bounds harness
      memory size and pushes the fixture toward a minimal RAM
      footprint (256-512 MiB is a good target; do not exceed
      1 GiB)
- [ ] Per-image size <= 2 GiB on disk (compressed where the
      distribution channel supports it), so CI download time
      stays bounded

## Constraints

- **ASCII only** in any source / docs / commit messages / output
  (workspace convention; see root `CLAUDE.md`).
- **Reproducible build**: same recipe + inputs -> byte-identical
  qcow2 output. Use deterministic timestamps, sorted file
  ordering, fixed UUIDs, pinned package versions.
- **No `Co-Authored-By:` trailer** on commits.
- **Author**: `Auke Kok <sofar@foo-projects.org>`.
- **Stay in your lane**: do **not** modify the `test-vm/` crate.
  If the test-vm contract needs to change to support the fixture,
  record it in your component's `STATUS.toml` (a new
  `[blockers].internal` entry citing `test-vm`) and surface it
  to the maintainer rather than editing across components.

## Suggested approach (advisory, not prescriptive)

**Tooling**: prefer `mkosi` (systemd-native, no Python in the
build runtime, aligns with the Ur Project "no Python anywhere"
ethos for products). `virt-builder` + libvirt is acceptable.
`diskimage-builder` (Python-based) is OK for fixtures since this
is host-side build infrastructure, not distro content -- but
mkosi will pay off long-term as the Ur Project's own image-building
story matures.

**Base distro**: Fedora Cloud (well-trodden, easy to get to
working sshd) or Alpine (smaller, faster boot under TCG). Pick
whichever lands the first milestone faster; document the choice
in the fixture's README. The Ur Project's own composed images
(`compose-fhs`, `compose-disk`) are not the right base yet --
those components are upstream of this work.

**Image contents** (minimum):

- minimal kernel + initrd appropriate for the arch
- systemd + openssh-server (or OpenRC + dropbear on Alpine; the
  harness only cares that ssh on tcp/22 works)
- the harness public key in `authorized_keys`
- nothing else, unless a specific integration test demands it

**Key management**:

- ed25519 keypair (faster handshake than RSA, smaller key)
- public key embedded in the image at build time
- private key distributed alongside the image. The matching
  private key is the only way to talk to the image; since the
  image's `authorized_keys` is baked at build time, the private
  key is also a test fixture and can be checked into the
  fixture's repo / artifact bundle. Document it as test-only in
  the fixture's README and never reuse the keypair for anything
  else.

**Firmware (aarch64)**: the harness's `TEST_VM_FIRMWARE` env
var points at an EDK2 / AAVMF blob. Common paths on the host:

- Fedora: `/usr/share/edk2/aarch64/QEMU_EFI.fd`
- Debian/Ubuntu: `/usr/share/AAVMF/AAVMF_CODE.fd`

The fixture does not need to ship the firmware -- CI installs it
via the host package manager and exports the path.

## Suggested location

A new top-level workspace component, e.g. `test-vm-images/`,
with the same layout as other components in this workspace:

```
test-vm-images/
  STATUS.toml          # per docs/design/status.md
  CLAUDE.md            # per-developer (local, not committed)
  recipes/
    fedora-x86_64.mkosi
    fedora-aarch64.mkosi
    (or virt-builder equivalents)
  keys/
    id_ed25519         # test-only private key
    id_ed25519.pub     # baked into authorized_keys
  scripts/
    build.sh           # `make` or `just` entry point
  README.md            # build command + artifact destination
```

The maintainer should create the directory and approve the
component before you start writing code there (this workspace
follows a stay-in-your-lane convention; creating new top-level
components is a maintainer call).

## End-to-end integration test (target for the fixture)

When the fixture lands, this test belongs in
`test-vm/tests/integration.rs`. The current `test-vm/tests/scaffold.rs`
already covers the no-image error path; this is the gated
companion. **You do not write this -- the test-vm maintainer
adds it once your fixture is available.**

```rust
use std::path::PathBuf;
use test_vm::boot;

#[test]
fn end_to_end_against_base_image() {
    let Some(image) = std::env::var_os("TEST_VM_BASE_IMAGE").map(PathBuf::from) else {
        return; // skip when not configured
    };

    let mut vm = boot(&image).expect("boot");

    let uname = vm.exec("uname -a").expect("uname");
    assert_eq!(uname.exit_code, 0, "uname failed: {}",
               String::from_utf8_lossy(&uname.stderr));
    assert!(!uname.stdout.is_empty());

    vm.snapshot("baseline").expect("snapshot");
    vm.exec("touch /tmp/dirty").expect("touch");
    vm.restore("baseline").expect("restore");

    let check = vm.exec("test -f /tmp/dirty").expect("check");
    assert_ne!(check.exit_code, 0, "restore should have wiped /tmp/dirty");

    vm.shutdown().expect("shutdown");
}
```

CI invocation:

```bash
export TEST_VM_BASE_IMAGE=/path/to/fedora-x86_64.qcow2
export TEST_VM_SSH_KEY=/path/to/id_ed25519
cargo test -p test-vm --test integration -- --include-ignored
```

(Or unset `TEST_VM_BASE_IMAGE` to silently skip.)

## First milestone (smallest useful slice)

A single x86_64 fixture that drives the above integration test
to green. Aarch64 + the second arch image is the second
milestone. The test-vm wiring is multi-arch ready, but the spec
does not require a dual-arch fixture for the first cut.

## Out of scope for this work

- Any modification to `test-vm/` source (the wiring is done).
- CI artifact hosting / distribution mechanism (e.g. uploading
  the qcow2 to a release artifact store). Separate workstream.
- Guest packages beyond what's required to run sshd and reach a
  shell. Per-test setup belongs in the per-test code, not in the
  base image.
- Ur Project-on-Ur Project: using the Ur Project's own composed images as the
  base image. The composition pipeline (`compose-fhs`,
  `compose-disk`) is upstream of this; bootstrapping from an
  existing distro is the right starting point.

## References

- spec: `docs/components/test-vm.md`
- crate source: `test-vm/src/` (especially `vm.rs`, `qemu.rs`,
  `ssh.rs`)
- crate status: `test-vm/STATUS.toml`
- workspace conventions: root `CLAUDE.md`
- status protocol: `docs/design/status.md`
- testing strategy: `docs/design/testing.md`
- per-component status overview: `for f in $(find . -name
  STATUS.toml -not -path './.git/*'); do echo === $f ===; cat
  $f; echo; done`
