# Ur Linux -- Documentation

A Linux distribution from first principles, designed in the open and built deliberately.

The Ur Linux package system is layered: a build layer produces canonical raw artifacts (RPM-shaped, FHS-respecting, Rust-native tooling with no Python in the code that builds the distribution; Python *content* is fine), and a composition layer turns those into deployable shapes (FHS install, immutable slices, OCI images, bootable disk images). Authoring is automated by an "autobuilder" that consumes upstream tarballs and emits signed manifests directly -- humans write nudges, not specs.

Single-person BDFL project, early design phase. The architecture and design choices are documented here so the work can be split into discrete components for parallel development as contributors arrive.

## Documentation map

- [`ARCHITECTURE.md`](ARCHITECTURE.md) -- architectural summary; start here.
- [`design/orchestration.md`](design/orchestration.md) -- how recipes, images, the catalog, and the orchestrator daemon fit together end-to-end. Read after ARCHITECTURE.md if you want one tie-in narrative before diving into individual design docs.
- [`design/`](design/) -- established design choices, in topical chunks.
- [`components/`](components/) -- per-component task specs, sized for individual assignment.
- [`glossary.md`](glossary.md) -- terminology used throughout the project.

## Status

Design phase. No code yet. The Cargo workspace exists; component crates will be scaffolded as work begins on them.

## License

GPL-3.0-or-later -- see [`../LICENSE`](../LICENSE).
