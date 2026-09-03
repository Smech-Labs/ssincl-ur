# Vision

The Ur Project exists because Linux package management is fragmented, technically dated, and authored by hand in ways that don't scale. The bet:

1. **The package format itself need not be authored by humans.** Modern upstream projects expose enough metadata (build systems, license files, manifest schemas) that an autobuilder can generate canonical packaging mechanically, with humans nudging only the long tail.
2. **The same canonical artifact should compose into every deployment shape.** FHS install, immutable image, container layer, bootable disk -- these are output formats, not separate build pipelines.
3. **Install-time code is technical debt.** Every scriptlet is a security risk, a reproducibility hazard, and a compatibility break waiting to happen. systemd's primitives plus a fixed trigger set replace what scriptlets historically did.
4. **Trust must be cryptographic, not procedural.** Sign the manifest, hash every file, verify by content. Anyone with the source should be able to rebuild and check.

## Aesthetic preferences

- **Rust-native, no Python.** The package manager and its tools are written in Rust. Build dependencies *on* Python are fine (Python is a package); but Python *in* the toolchain itself is rejected as legacy weight.
- **FHS-respecting.** `/usr/bin/foo` lives at `/usr/bin/foo`. Nix-store-style hashed paths are rejected at the raw layer (composition can produce equivalent layouts downstream if needed, but they are not the canonical artifact).
- **Bold but pragmatic defaults.** "No scriptlets ever," "no epoch in versions," "no `-` as separator" are deliberate constraints chosen because the simpler form is sufficient once the surrounding infrastructure is right.

## What this is not

Not a fork of an existing distro. Not a replacement for dnf/apt that ships within Fedora/Debian. The goal is a coherent system, top to bottom, that makes opinionated choices because they're the right choices, not because backward compatibility forces them.

## Audience

Primary:

- **Server / enterprise admins** wanting a stable, predictable, FHS-compatible base.
- **Desktop end users** wanting atomic-update reliability via immutable slices.
- **Developers and power users** wanting reproducible toolchain environments.
- **Embedded / appliance / cloud-image** consumers wanting a minimal signed image story.

The layered architecture (FHS install + slice + OCI + disk image from one package set) is what makes serving all four audiences from one project tractable.
