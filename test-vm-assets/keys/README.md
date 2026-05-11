# Test-only ed25519 keypair

`id_ed25519` (private) and `id_ed25519.pub` (public) form a single ed25519 keypair used **only** by the `test-vm-assets` build artifacts and the `test-vm` harness:

- The public key is baked into the image's `/root/.ssh/authorized_keys` at build time.
- The private key is read by the harness via `TEST_VM_SSH_KEY` to talk to the running VM.

Both are checked into the repository on purpose. The image's `authorized_keys` is fixed at build time, so the matching private key is itself part of the test fixture; there is no benefit to keeping it secret and a strong benefit (reproducibility, no out-of-band key distribution) to keeping it pinned.

## Do not reuse

This keypair is **test-only**. It has no value as a secret -- it is published in this repository. Never reuse it to authenticate against anything you do not want anyone with a clone of this repo to access. Treat it like any well-known throwaway key.

## Rotation

If the keypair must be rotated, regenerate with:

```
ssh-keygen -t ed25519 -N "" -C "test-vm-assets test-only key (do not reuse)" -f id_ed25519
```

Then rebuild every artifact that bakes the public key (currently: `fedora-x86_64-qcow2`, eventually `fedora-aarch64-qcow2`), repin `hashes.toml`, and commit.
