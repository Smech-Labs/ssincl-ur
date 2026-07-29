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
pkg install <spec>...              # <spec> may be a package or a +set (see below)
pkg remove <name>...               # <name> may be a package or a +set
pkg upgrade [<name>...]
pkg search <query>                 # names + capabilities (--provides/--requires/--conflicts)
pkg search --file <path>           # which package ships this path -- repo chain AND installed
pkg query <name>
pkg verify <name>
pkg info <name>

pkg list-sets [--all]              # installed sets (selection roots); --all adds the chain's
pkg set list                       # older spelling of `pkg list-sets --all`
pkg set show +<name>               # union members + contributing repo + resolved N-V-R

pkg compose slice  --output <path> --closure <spec>...
pkg compose oci    --output <path> --closure <spec>...
pkg compose image  --output <path> --closure <spec>...

pkg bundle         --output <path>.pkgtar --closure <spec>...
pkg bundle install <bundle>.pkgtar

pkg sign  <pkg-meta>  --key <keyfile>
pkg verify-sig <pkg-meta>
```

Output: human-readable by default; `--json` for structured output (machine consumption, CI integrations, pkg-cli embedded in scripts). Tracing goes to stderr under `-v`/`-vv`/`-vvv` (outcome / progress / per-item waterfall) so stdout stays parseable at any level; the contract and the per-command map are in `pkg-cli/VERBOSITY.md`.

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

### Subpackage expansion

- **A bare name means the package's runtime content**: every subpkg the winning repo carries for that name, minus build-derived output (`debug`, `debugsrc`, `source`, `man`, `doc`, `info`, `lang`), development content (`dev`, `staticdev`), and `server`. There is no `main` subpkg to default to -- `bin` is a content class, and plenty of packages ship none.
- **`server` is never automatic.** A listening daemon changes what the machine *is*, so installing samba for `smbclient` or openssh for `ssh` must not also land `smbd` or `sshd`. Name it (`openssh/server`) or add `server` to `[install] include_subpkgs` to opt a machine in wholesale. This is what makes a recipe's server split worth doing: before it, the bare name took the daemon straight back ([`docs/design/naming.md`](../design/naming.md), "Server daemons").
- **An explicit `name/subpkg` is validated against the repo**, never passed through: a subpkg the winning repo does not carry is refused by name, listing what is on offer, rather than becoming a zero-candidate resolver goal.

## Sets

A `+name` spec is a **set**: a named, unversioned member list resolved against the chain. Full semantics in [`docs/design/package-sets.md`](../design/package-sets.md); the CLI-facing rules:

- **Union across the chain, not shadowed.** Every repo's `sets.json` that defines `+name` contributes members; the CLI unions them, then resolves each *member* through the ordinary position-decides pins chain above. Set union and package shadowing are orthogonal. Scalar metadata (`description`) comes from the highest-precedence repo.
- **The unmap is version-blind until the last step.** Reading `sets.json`, unioning, expanding nested `+sets` (cycle-checked), and flattening to a member list involve no version knowledge. Only then does each member go through the pins chain and into pkg-resolve. A set with no definition in any repo is an unknown-set hard error; a *member* with no pin is held-and-reported like any other unpinned name (fatal only under `--strict` / compose).
- **A member may narrow to one subpkg.** `vim` means the package's whole runtime content, `vim/minimal` means that subpkg alone -- the same `name/subpkg` token the CLI already accepts as a spec, and the two are different selections that never dedup each other. The package name still resolves through the chain (position decides, whole names shadow); the coordinate only picks a subpkg out of the winner. A coordinate whose winning repo ships no such subpkg is held-and-reported like an unpinned name, not a hard error.
- **`+name` is a selection root, re-expanded every converge.** `install` records the intent `+name`, never the frozen expansion; each converge re-derives membership from the current `sets.json`, so producer-side edits reach the system with no per-machine action. A set root whose `sets.json` is unreachable **holds that root's converge** rather than treating the set as empty -- never orphan on absence of information.
- **`+name` never takes an `@repo` suffix.** A set is inherently a chain-wide union; `+dev-tools@Common` is a grammar error, not "Common's slice." See [`docs/design/naming.md`](../design/naming.md) and package-sets "Grammar".
- **`remove +name`** drops the set root; members no other root reaches become orphans on the same converge. **`install <member>`** promotes an already-present member to an explicit root ("mark manual"), the escape valve for keeping a package after it leaves a set.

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
