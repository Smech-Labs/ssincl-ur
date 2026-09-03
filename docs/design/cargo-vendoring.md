# Cargo dependency sourcing (superseded)

**Superseded by [`rust-packaging.md`](rust-packaging.md).**

This document specified a per-application *transient vendoring* model: each
Rust recipe pinned every dependency `.crate` as a source, and prep
assembled a throwaway cargo offline vendor tree so `cargo build --frozen`
could compile the whole dependency graph from source inside the sandbox.
Its enabling `cargo-lock` source kind was never implemented.

That model is obsolete. The Ur Project now packages each crate once as a compiled
`.rlib`/`.rmeta` library (`rustlib` subpackage), tracked by the `rustlib:`
capability and rebuilt through the ABI-drift machinery. See
[`rust-packaging.md`](rust-packaging.md) for the packaging model and
[`rustlib-capability.md`](rustlib-capability.md) for the capability.
