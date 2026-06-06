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
