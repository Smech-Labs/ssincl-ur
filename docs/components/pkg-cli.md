# pkg-cli

**Layer:** CLI
**Sizing:** S (~2 weeks MVP, +continuous)
**Status:** Not started

## Purpose

Single Rust binary that wires the library crates together as a user-facing CLI. The libraries do the work; the CLI is a thin presentation layer.

## Position in architecture

- **Depends on:** all package-management library crates (pkg-format, pkg-install, pkg-resolve, pkg-gc, pkg-tar, pkg-tuf, pkg-state, compose-* for composition subcommands).
- **Depended on by:** end users.

## Subcommand surface (planned)

```
pkg install <spec>...
pkg remove <name>...
pkg upgrade [<name>...]
pkg search <query>
pkg query <name>
pkg verify <name>
pkg info <name>

pkg compose slice  --output <path> --closure <spec>...
pkg compose oci    --output <path> --closure <spec>...
pkg compose image  --output <path> --closure <spec>...

pkg bundle         --output <path>.pkgtar --closure <spec>...
pkg bundle install <bundle>.pkgtar

pkg sign  <pkg-meta>  --key <keyfile>
pkg verify-sig <pkg-meta>
```

Output: human-readable by default; `--json` for structured output (machine consumption, CI integrations, pkg-cli embedded in scripts).

`pkg info` and `pkg search` render the manifest's `[meta]` table (description, homepage, summary). `[meta]` is identical across a source build's subpackages; class-specific wording ("development files for ...") is derived from the subpkg name at display time, never read from the manifest.

## Repo configuration and the chain

Repos are configured as drop-in TOML files under `/etc/pkg/repos.d`, one per repo, so a repo can be added or disabled by adding or removing a file:

```toml
name     = "Common"
url      = "http://host:8082/Common"
tuf_root = "/etc/pkg/tuf/Common/root.json"
priority = 20
enabled  = true
consumes = ["Base"]        # fallback only; see below
```

A repo may instead carry `path` for a local repo root. `--repo-url` / `--tuf-root` remain, positionally paired, and override the configured set entirely -- naming repos on the command line is a deliberate bypass, used for testing.

The configured repos are ordered into a **chain**, highest precedence first:

1. **Repos' own attested `consumes` edges** (`metadata/provisional_pins.json`, see `docs/design/repo.md`) win. A repo that states its own position outranks whatever the local config guesses.
2. **`consumes` in the config file** orders repos that publish no edge.
3. **`priority`** (descending) orders repos that no edge relates.

A consumed repo can never outrank its consumer, regardless of priority. Dangling edges, cycles, duplicate names, `url` without `tuf_root`, and `url` together with `path` are refused rather than silently ordered.

## Resolution and convergence

- **Position decides, not version.** The first repo in the chain that pins a name answers for that name. A repo that deleted a package has no pin and so no answer; its archived copy never wins by sorting higher.
- **Shadowing is name-level.** Every subpkg of a name comes from the one repo that wins that name. Subpkg-level fall-through would assemble a package from two repos at two different builds.
- **Convergence is identity, not comparison.** `upgrade` asks whether the installed artifact *is* the one the pin names, comparing payload digests -- never whether it is newer. Moving between repos at an identical N-V-R is real work; a rebuild that reproduced identical bytes is not; a downgrade needs no special case. See `docs/design/repo.md`, "The pin is a named pointer".
- **A subpkg the winning pin no longer carries is removed**, since its files belong to a superseded build -- but only when the winning repo demonstrably carries the pinned build without it. A repo that cannot answer for the name at all is a reason to hold.
- **Names no repo in the chain pins are held and reported**, never guessed at or dropped.

## Key invariants

- The CLI is thin. Significant logic lives in libraries; the CLI orchestrates and presents.
- All operations have a `--dry-run` mode (operates on Plan, not Apply).
- All operations exit non-zero on failure with a clear stderr message.
- `--json` output is stable and documented.

## Test requirements

- **Snapshot tests** per subcommand (`insta` or `trycmd`): given fixture state, command output is byte-stable.
- **Integration:** smoke test of every subcommand against a Fedora VM.
- **JSON output:** parses as valid JSON; documented schema.

## Acceptance criteria for MVP

- [ ] `install` / `remove` / `upgrade` / `search` / `query` work end-to-end.
- [ ] `compose slice` works.
- [ ] `bundle` produces a `.pkgtar`; `bundle install` consumes one.
- [ ] All subcommands have snapshot tests.
- [ ] Coverage >=85% (presentation logic; most coverage lives in libraries).
