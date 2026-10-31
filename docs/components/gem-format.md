# gem-format

**Layer:** Format & primitives
**Sizing:** S (~1 day)
**Status:** Implementing; `api_stable = false`

## Purpose

What a released RubyGems `.gem` is, as a set of tar members: the one rule that decides whether a plain tar is a gem whose payload should stand in for it. A `.gem` is an uncompressed tar of `metadata.gz` (the gzipped YAML `Gem::Specification`), `data.tar.gz` (the gem's files) and optionally `checksums.yaml.gz` and a `*.sig` per member. Every consumer that reads a source archive and must agree on what a gem's tree is -- the build's unpack and designer's license and malware scans -- asks this crate, so the build and the scans never read different trees.

## Position in architecture

- **Depends on:** nothing.
- **Depended on by:** autobuilder-core (unpack extracts a gem's `data.tar.gz` in place of its members), designer (`source_scan` walks into it).

A leaf so that designer, which does not link autobuilder-core, shares the rule without pulling in the build stack.

## Public API surface

```rust
pub const SPEC: &str = "metadata.gz";
pub const DATA: &str = "data.tar.gz";

/// `members` is every entry of a plain tar as (path, is a regular file), pax records left out.
/// True when they are only top-level regular files from the gem member set, SPEC and DATA among them.
pub fn is_member_set<'a>(members: impl IntoIterator<Item = (&'a str, bool)>) -> bool;
```

Paths are compared verbatim: a `./`-prefixed member is not a gem member, the same as rubygems' own reader.

## Acceptance

- [x] The member set, signed members, and every near miss (a missing member, an extra file, a nested `.sig`, a non-regular member) are unit-tested.
- [x] autobuilder-core and designer both call it; neither keeps its own copy.
