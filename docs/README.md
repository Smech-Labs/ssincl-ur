# The Ur Project -- Documentation

A Linux distribution from first principles, designed in the open and built deliberately.

The Ur Project package system is layered: a build layer produces canonical raw artifacts (RPM-shaped, FHS-respecting, Rust-native tooling with no Python in the code that builds the distribution; Python *content* is fine), and a composition layer turns those into deployable shapes (FHS install, immutable slices, OCI images, bootable disk images). Authoring is automated by an "autobuilder" that consumes upstream tarballs and emits signed manifests directly -- humans write nudges, not specs.

Single-person BDFL project, early design phase. The architecture and design choices are documented here so the work can be split into discrete components for parallel development as contributors arrive.

## Documentation map

- [`../README.md`](../README.md) -- what this is and how to stand one up.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) -- architectural summary; start here.
- [`design/orchestration.md`](design/orchestration.md) -- how recipes, images, the catalog, and the orchestrator daemon fit together end-to-end. Read after ARCHITECTURE.md if you want one tie-in narrative before diving into individual design docs.
- [`design/`](design/) -- established design choices, in topical chunks.
- [`components/`](components/) -- per-component task specs, sized for individual assignment.
- [`glossary.md`](glossary.md) -- terminology used throughout the project.

## Status

Building. The workspace carries the producer stack (dispatcher, designer, the watchers and review surfaces) and the `pkg` client; `make install` produces what an Ur Project machine gets. Bring-up steps are in the [root README](../README.md); the layout contract is [`design/deployment-layout.md`](design/deployment-layout.md).

## License

GPL-3.0-or-later -- see [`../LICENSE`](../LICENSE).
