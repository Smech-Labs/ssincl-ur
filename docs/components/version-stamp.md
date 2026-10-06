# version-stamp

**Layer:** Foundational utility
**Sizing:** XS (~1 day)
**Status:** MVP (2026-07-30; twelve consumers migrated, pkg-cli's local
mechanism retired)

## Purpose

One shared answer to "which build of the Ur Project is this?".

The `version` field in the workspace `Cargo.toml` is a deliberate
placeholder (`0.0.0`): the Ur Project is released by git tag, not by hand-edited
manifest fields, and 47 crates moving in lockstep per release is exactly
the bookkeeping the tag exists to avoid. The consequence was that every
binary built from `env!("CARGO_PKG_VERSION")` announced itself as
`dispatch 0.0.0`, no matter which tag it came from. Two deployments on
two machines were indistinguishable, and a version line in a bug report
carried no information at all.

pkg-cli solved this for itself in 2026-06 with a `build.rs`, a
`src/version.txt` carrying an `export-subst` placeholder, and a
`.gitattributes` rule -- correct, but serving exactly one binary out of
twenty. version-stamp is that mechanism with a single owner: it resolves
the version once at build time and every other crate reads the answer.

## Resolution contract

`build.rs` picks the first source that yields a non-empty answer:

1. **`src/version.txt`.** `git archive` rewrites the
   `$Format:%(describe:tags)$` placeholder in this file (the
   `export-subst` attribute in `version-stamp/.gitattributes`), so a
   `make dist` tarball carries its own version as *source content*.
   A build from the tarball therefore needs no `.git` and produces the
   same bytes every time -- what the reproducibility gate requires. In a
   checkout the file still holds the literal `$Format:...$` text, which
   reads as "not substituted, ask git".
2. **`git describe --tags --always --dirty`**, so a dev build says which
   commit it is.
3. **`CARGO_PKG_VERSION`**, i.e. the `0.0.0` placeholder, if this is
   neither a tarball nor a git checkout.

The ordering logic lives in `src/pick.rs`, which `build.rs` pulls in with
`include!` and the test suite calls directly with all three sources
synthesized. It is the only part of the crate with branches, and it is
tested without needing a git repository or a tarball to exist.

## Public API surface

```rust
/// The version of this build: the release tag in a `make dist`
/// tarball, the `git describe` of the checkout in a dev build.
pub const VERSION: &str;

/// `<component>/<version>`, for HTTP User-Agent strings and MCP
/// server-info. A function rather than a const because `concat!` cannot
/// take a const, and the callers each name themselves.
pub fn stamp(component: &str) -> String;

/// The resolution order above, as a pure function over its three
/// sources. Exported for `build.rs` and for tests.
pub fn pick(substituted: Option<&str>, described: Option<&str>, cargo: Option<&str>) -> String;
```

Adopting it is a dependency line plus `version_stamp::VERSION`. There is
nothing per-crate to configure: no second `build.rs`, no `version.txt`
copy, no `.gitattributes` rule.

## Consumers

pkg-cli, dispatcher, dispatch-web, dispatch-cli, designer (binary, MCP
server-info, and the `designer-api` `uds_http::cli::api_main` argument),
license-mcp, cve-mcp, cve-watcher, repo-search, upstream-resolver,
upstream-watcher (two ureq User-Agents and its MCP `initialize`), and
bump-watcher.

`uds_http::cli::api_main` takes the version as a parameter and stays
version-agnostic; the four `*-api` binaries pass `version_stamp::VERSION`
in.

## Constraints

- **Zero dependencies**, including build-dependencies. It sits below
  everything and must never widen the signature surface of a crate that
  links it.
- **No runtime git.** The version is resolved at build time and baked in;
  nothing looks for `.git` at run time, and an installed binary works
  with no git present.
- **Rebuild triggers are load-bearing.** `build.rs` asks
  `git rev-parse --git-dir --git-common-dir` where they live (in a
  worktree or submodule `.git` is a file), then declares
  `rerun-if-changed` on each that exists: `<git-dir>/logs/HEAD` first,
  since the reflog is appended on every commit, checkout, reset and
  merge; `<git-dir>/HEAD` and `<common-dir>/packed-refs` for a repo with
  no reflog; and `<common-dir>/refs/tags`, because `git tag` moves no
  HEAD and only that directory's mtime catches a new tag. `HEAD` and
  `packed-refs` are not sufficient on their own -- committing on a branch
  leaves `HEAD` at `ref: refs/heads/<branch>` byte for byte, so watching
  only those two (as the pkg-cli original did) let the baked version go
  stale until an unrelated edit forced a rebuild.
- **Known limitation: the `-dirty` suffix can lag.** Going dirty or clean
  in place is not a rebuild trigger, and making one out of it would mean
  recompiling this crate and everything downstream of it on every single
  `cargo build`. Release tarballs are unaffected -- there the version is
  source content and no `.git` is consulted.
- Because every dependent recompiles when this crate does, the
  dependency belongs in binary targets and in the small library crates
  that publish a `VERSION`/`SERVER_VERSION` constant -- not threaded
  through large libraries that have no version to report.

## Testing

Unit tests over `pick` covering each source in isolation and each
fall-through between them: substituted tarball content wins over
describe; the unsubstituted `$Format:` placeholder falls through;
empty, whitespace-only and absent inputs fall through; the Cargo version
is the last resort; nothing at all yields `unknown`; trailing newlines
are trimmed. One test asserts the *baked* `VERSION` is neither empty nor
`0.0.0` nor a raw `$Format:` string, which fails loudly if the mechanism
silently stops resolving.

Both build paths are checked end to end: a checkout build reports
`git describe`, and a build from an extracted `make dist` tarball --
in a directory with no `.git` anywhere above it -- reports the
substituted tag.

`license-mcp`'s smoke test previously asserted
`VERSION == env!("CARGO_PKG_VERSION")`, which held only while the version
was a placeholder; it now asserts the opposite, pinning the property that
the binary prints a real version.
