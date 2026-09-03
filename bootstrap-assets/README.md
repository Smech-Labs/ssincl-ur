# bootstrap-assets

Produces the **stage0** set of Ur Project-format packages by converting upstream Fedora RPMs. Consumed by `pkg-build` to provide a buildroot before Ur Project-native packages exist (the classic distro bootstrap problem). See [`../docs/design/buildroot.md`](../docs/design/buildroot.md) for the full bootstrap model.

This is a **build-asset component**, not a Cargo crate. The generic shape and lifecycle live in [`../docs/design/build-assets.md`](../docs/design/build-assets.md).

## Why RPMs, not source builds

The point of stage0 is to short-circuit the chicken-and-egg: `pkg-build` needs a buildroot to run, but the canonical buildroot is itself produced by `pkg-build`. Converting already-built RPMs sidesteps the cycle:

- `rpm2cpio` is deterministic; the conversion is a pure transformation, no build is performed.
- Fedora RPMs are signed by a known release key, providing a clear trust root.
- The set required to bootstrap a Rust + glibc + binutils + autotools + cmake + meson toolchain is small enough (~50-100 packages) to enumerate by hand.

Once stage0 is bootable, `pkg-build` rebuilds those same packages from upstream source as Ur Project-native artifacts, and the stage0 imports are retired.

## Layout

Per the generic build-asset shape from [`../docs/design/build-assets.md`](../docs/design/build-assets.md):

```
bootstrap-assets/
  STATUS.toml          per docs/design/status.md
  README.md            (this file)
  hashes.toml          pinned sha256 + size for every converted package
  recipes/             one .toml per converted RPM
  scripts/
    build.sh           entry point: ./scripts/build.sh <name>
    convert-rpm.sh     rpm -> Ur Project tar.zst + manifest
    verify.sh          check hash against hashes.toml
    materialize.sh     temporary: assemble a stage0 sysroot directly
                       (sunsets when compose-fhs.open_at is operational)
  keys/                stage0 ed25519 signing keypair (test-only trust scope)
  out/                 gitignored; converted packages land here
```

Recipes and `hashes.toml` are committed; the `out/` directory is not.

## Recipe shape

Each `recipes/<name>.toml` pins one upstream RPM:

```toml
upstream_name      = "glibc"
upstream_version   = "2.42-12.fc43"
upstream_url       = "https://dl.fedoraproject.org/pub/fedora/linux/updates/43/Everything/x86_64/Packages/g/glibc-2.42-12.fc43.x86_64.rpm"
upstream_sha256    = "<64-hex>"
upstream_signed_by = "<Fedora release-key fingerprint>"
ur_name       = "glibc"
ur_version    = "2.42"
ur_release    = "stage0.1"
ur_arch       = "x86_64"
```

`upstream_url` always points at `dl.fedoraproject.org` (sigul-signed mirror); kojipkgs.fedoraproject.org carries unsigned build outputs and is not used.

The `stage0.<n>` suffix in `ur_release` distinguishes stage0 imports from rebuilt Ur Project-native packages of the same version, and lets `pkg-resolve` prefer the native build once it exists.

Recipes are not hand-written: `scripts/regen-closure.sh` materializes the full set from `bootstrap.toml` (Fedora release + fingerprint + seed list + mirror base). See "Regenerating recipes" below.

## Regenerating recipes

The entire `recipes/` directory is computed from `bootstrap.toml`:

```toml
fedora_release      = 43
fedora_fingerprint  = "C6E7F081CF80E13146676E88829B606631645531"
mirror_base         = "https://dl.fedoraproject.org/pub/fedora/linux"
target_arch         = "x86_64"
seeds = [ "rust", "cargo", "gcc", "gcc-c++", "glibc-devel",
          "binutils", "make", ..., "openssl-devel", "xz-devel" ]
```

`scripts/regen-closure.sh` reads `bootstrap.toml`, asks `dnf5` for the transitive `Requires:` closure of a package set against the configured Fedora release (`--setopt=install_weak_deps=False`, no `Recommends:`), downloads each resolved RPM into `.rpm-cache/`, computes its sha256, and writes one `recipes/<name>.toml` per package. It has two modes:

- **`redo`** -- resolve the closure of *all* seeds, rewrite every recipe to the current Fedora state, and remove recipes no longer in the closure. Idempotent: re-runs with no upstream drift produce no recipe changes. This is the "re-pin the whole seed to the current Fedora release" path. Bare `./scripts/regen-closure.sh` (no arguments) is an alias for `redo` and prints a one-line hint that `grow` exists.

- **`grow <pkg> [<pkg>...]`** -- additive only. Resolve the closure of *only* the named new package(s) and write `recipes/<name>.toml` for each resolved package that does not already have a recipe. Existing recipes are left byte-for-byte untouched and nothing is removed, so the frozen Fedora pin does not drift. The named packages are appended to the `seeds` array in `bootstrap.toml` (if not already present) so a later `redo` stays consistent. This is the everyday "add a couple of seeds" path.

Because the Fedora pin is frozen for the bootstrap window, `grow` is the everyday path: it adds exactly the true closure of the named new packages without churning the ~200 unrelated existing recipes to newer Fedora point releases. Reserve `redo` for a deliberate full re-pin (e.g. a Fedora release bump).

Adding a seed without drift:

```
# Resolve perl-open's closure and add only its new recipes:
./scripts/regen-closure.sh grow perl-open
```

Bumping to a new Fedora release is a four-step operation:

```
# 1. Fetch the new release key into the keyring blob, export armored:
curl -sSL https://fedoraproject.org/fedora.gpg | gpg --batch --import
gpg --export --armor <NEW-FINGERPRINT> > keys/fedora-<N>.asc

# 2. Edit bootstrap.toml: fedora_release = <N>, fedora_fingerprint = <new>.

# 3. Regenerate all recipes (full re-pin):
./scripts/regen-closure.sh redo

# 4. Convert + commit.
```

The seed list in `bootstrap.toml` is release-independent and should rarely change.

## Building

```
./scripts/build.sh glibc
./scripts/verify.sh glibc
```

`scripts/build.sh` performs:

1. Downloads the upstream RPM (or uses a local cache).
2. Verifies its sha256 and GPG signature against the pinned upstream key.
3. Runs `rpm2cpio` and re-archives the cpio stream as `tar.zst` with deterministic options.
4. Synthesizes an Ur Project-format manifest from the rpm's file list and per-file content hashes.
5. Signs the manifest with the stage0 ed25519 key.

Outputs land in `out/<name>-<version>-<release>.<arch>.tar.zst` alongside the manifest. The build must be deterministic: same recipe + same inputs -> byte-identical output.

## Consuming

`pkg-build` (in caller-supplied-buildroot mode -- see [`../docs/components/pkg-build.md`](../docs/components/pkg-build.md)) consumes a *materialized* stage0 sysroot, not the raw converted packages. Production flow:

1. `compose-fhs.open_at(state_root, /tmp/stage0-XXXX).install_closure(stage0_packages)` -- materialize the stage0 package set into a tmpdir.
2. Hand the resulting path to `pkg-build` via `BuildPlan.buildroot`.

Until `compose-fhs` is operational, `scripts/materialize.sh` provides a temporary direct-unpack path that walks the converted `tar.zst`s in dependency order and stages them into a directory. This is a documented hack with a sunset condition (the `compose-fhs.open_at` MVP).

## Keys

The ed25519 keypair under `keys/` is the **stage0 signing key**. Its trust scope is exactly "stage0 sysroots used during bootstrap"; it is not the project root key and never signs Ur Project-native packages. Once self-hosting is achieved and stage0 imports are retired, the key is rotated out and its signatures stop being trusted.

The conversion can always be re-run from the committed recipes with a fresh key. The key itself is convenience, not a trust root.

## Trust model

Three signature layers:

1. **Fedora release key** signs the upstream RPM. Verified by `scripts/build.sh` against a fingerprint pinned in this README and in the recipe.
2. **Stage0 ed25519 key** (committed under `keys/`) signs the converted Ur Project manifest. Establishes trust within the Ur Project toolchain.
3. **Project root signing key** is *not* used here. Stage0 packages are explicitly second-class; the root key only signs Ur Project-native packages.

The human running the conversion is the trust bridge between (1) and (2): they verify Fedora's signature, run the deterministic conversion, sign with the stage0 key. `scripts/build.sh` does not skip any of these steps.

## Reproducibility

The conversion is gated by the same N-times-byte-identical CI check as every other build-asset recipe -- no carve-out for stage0, per [`../docs/design/testing.md`](../docs/design/testing.md).

Concrete invocations:

- `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@$SOURCE_DATE_EPOCH`
- `zstd --long -19` (deterministic at a fixed level)
- `SOURCE_DATE_EPOCH` is the upstream RPM's BuildTime header value
- Manifest generation: file list sorted by path; per-file sha256s computed in sorted order

## See also

- [`../docs/design/buildroot.md`](../docs/design/buildroot.md) -- buildroot model and stage0 role.
- [`../docs/design/build-assets.md`](../docs/design/build-assets.md) -- generic build-asset lifecycle.
- [`../docs/design/testing.md`](../docs/design/testing.md) -- reproducibility-as-CI-gate.
- [`../docs/components/pkg-build.md`](../docs/components/pkg-build.md) -- pkg-build's buildroot modes.
- [`../docs/components/compose-fhs.md`](../docs/components/compose-fhs.md) -- target_root materialization.
- [`../test-vm-assets/README.md`](../test-vm-assets/README.md) -- the other build-asset component, follows the same shape.
