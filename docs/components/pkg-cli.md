# pkg-cli

**Layer:** CLI
**Sizing:** S (~2 weeks MVP, +continuous)
**Status:** Implementing -- `api_stable = false`, ~89% (see [`STATUS.toml`](../../pkg-cli/STATUS.toml))

## Purpose

Single Rust binary that wires the library crates together as a user-facing CLI. The libraries do the work; the CLI is a thin presentation layer.

## Position in architecture

- **Depends on:** all package-management library crates (pkg-format, pkg-install, pkg-resolve, pkg-tar, pkg-tuf, pkg-state, compose-* for composition subcommands). Removal-safety checks reach pkg-gc through pkg-install.
- **Depended on by:** end users.

## Subcommand surface

Each command's full contract is its man page under [`docs/man/pkg/`](../man/pkg/); the JSON shapes are in `pkg-cli/JSON.md`.

```
pkg install <spec>...              # <spec> may be a package or a +set (see below)
pkg remove <name>...               # <name> may be a package or a +set
pkg autoremove                     # remove what no selection root reaches
pkg upgrade [<name|+set>...]
pkg upgrade --to <pins.toml|image.json>   # converge onto one published build
pkg check-update [<name>...]       # exit 100 when updates are available, 0 when none
pkg stage-update [<name|+set>...] [--prune]  # pre-download what upgrade would install
pkg search <query>                 # names + capabilities (--provides/--requires/--conflicts)
pkg search --file <path>           # which package ships this path -- repo chain AND installed
pkg query <name>
pkg verify --all | <name|+set>...
pkg repair <name>                  # re-lay files verify reports drifted
pkg info <name>
pkg license [<spec>]               # declared licenses; --check against [license] policy
pkg sbom                           # SPDX / CycloneDX of the installed set
pkg triggers list | run            # the trigger ruleset, or run it now
pkg completion <shell>

pkg list [--all]                   # the installed set; --all lists what the chain makes current
pkg list-sets [--all]              # installed sets (selection roots); --all adds the chain's
pkg set list                       # older spelling of `pkg list-sets --all`
pkg set show +<name>               # union members + contributing repo + resolved N-V-R

pkg repo list [--all]              # configured repos in chain order; --all adds disabled and provenance-only ones
pkg repo add <base-url>            # fetch anchor, verify, confirm, write the drop-in
pkg repo remove <name>             # drop the drop-in, its anchor and its trust floor
pkg repo enable | disable <name>

pkg compose --composition <composition.toml>
pkg compose root   --output <dir>  --closure <spec>...
pkg compose slice  --output <path> --closure <spec>...
pkg compose oci    --output <path> --closure <spec>...
pkg compose image  --output <path> --closure <spec>...

pkg bundle create  --output <path>.pkgtar --tuf-dir <dir> [--closure <spec>...]
                                   # no --closure: everything <dir>'s repo ships
pkg bundle install <bundle>.pkgtar [--spec <spec>]... [--full-closure]
                                   # installs onto this system

pkg history [--package <name>] [-n <N>]    # committed transactions, newest first
pkg history info <seq>                     # one transaction: changes, roots, pins
pkg history export <seq> [--output <f>]    # its snapshot as a pins file
pkg rollback [--to <seq>] [--transient]    # undo the newest transaction, or return to <seq>
pkg pin [<name>...]                        # hold at the installed build; no names: list
pkg unpin <name>... | --all

pkg offline export-pins                    # air-gapped: -> <hostname>.pins.toml
pkg offline bundle-create --pins <file>    # connected:  -> <hostname>.pkgtar
pkg offline upgrade <bundle>               # air-gapped: converge

pkg sign  <pkg-meta>  --key <keyfile>
pkg verify-sig <pkg-meta>

pkg keygen [--force]                       # -> $XDG_CONFIG_HOME/pkg/build.key
pkg build <recipe-dir> --out <repo-dir>    # local build into a signed local repo
pkg provenance verify <name|pkg-meta> [--with-extra-repo FILE]   # record signed, output bound, inputs intact
pkg provenance rebuild <name|pkg-meta> [--with-extra-repo FILE]  # verifying replay of a published build
pkg provenance download-sources <name|pkg-meta> --out <dir> [--with-extra-repo FILE]
```

Output: human-readable by default; `--json` for structured output (machine consumption, CI integrations, pkg-cli embedded in scripts). Tracing goes to stderr under `-v`/`-vv`/`-vvv` (outcome / progress / per-item waterfall) so stdout stays parseable at any level; the contract and the per-command map are in `pkg-cli/VERBOSITY.md`.

Network settings (proxy) come from `pkg.toml`'s `[network]` table, pkg.toml(5). A command that opens with a metadata walk first prints `pkg-<version> starting, fetching <repos>` (not under `--json`), and every failure ends with `version: pkg-<version>` (`"version"` in the `--json` envelope); see `pkg-cli/VERBOSITY.md` and `pkg-cli/JSON.md`.

**`--collapse` is global, and one rule.** A package is split into subpackages by autobuilder-classify; an operator names packages. Every human listing therefore faces the same choice, so one flag makes it for all of them and one implementation carries it out (`common::collapse`, shared by the listing, the plan, the closure and search -- a row folded in one must mean what a row folded in another means). `main` (the default everywhere but `pkg list`) folds each package's runtime subpackages into one row carrying the classes in brackets and leaves non-runtime ones (dev, man, doc, lang, server, debug, debugsrc, source) on their own `name/subpkg` row; `none` is one row per subpackage. It reaches the transaction plan (`install`, `upgrade`, `remove`, `autoremove`, `bundle install`, `offline upgrade` -- all one plan printer), the closure `compose` prints, `search`'s name and capability hits, the fetch progress lines (a folded row is one fetch, finished when its last payload lands), and `list`. Presentation only: JSON is always the flat per-subpkg list.

Two consequences of "presentation only" that are easy to get wrong, and are therefore rules. **Counts stay denominated in subpackages** -- the plan's `fetch:` line and compose's `closure (N package(s))` header say what will be downloaded, not what is on screen, so they do not move with the flag; two `--collapse` levels must not disagree about how big the same transaction is. The live fetch counter is the one exception: it counts the rows it prints, so its finished lines can be read against it, while its byte total stays the transaction's. **A folded row may not claim a per-subpkg fact as its own**: each subpackage has its own payload, so an upgrade row shows the rebuild digest pair only when it stands for exactly one of them and otherwise says `(rebuild)`. Where a per-row detail is long and occasional -- those digests, the capabilities a search matched -- it renders past the subpackage bracket rather than in a padded column, so one row cannot push every other row's bracket out to its width.

`pkg info` and `pkg search` render the manifest's `[meta]` table (description, homepage, summary). `[meta]` is identical across a source build's subpackages; class-specific wording ("development files for ...") is derived from the subpkg name at display time, never read from the manifest.

## Repo configuration and the chain

Repos are configured as drop-in TOML files under `/etc/pkg/repos.d`, one per repo, so a repo can be added or disabled by adding or removing a file:

```toml
name     = "Common"
url      = "http://host:8082/Common"
tuf_root = "/etc/pkg/common.root.json"
priority = 20
enabled  = true
consumes = ["Base"]        # fallback only; see below
```

A repo may instead carry `path` for a local repo root. `--repo-url` / `--tuf-root` remain, positionally paired, and override the configured set entirely -- naming repos on the command line is a deliberate bypass, used for testing.

The configured repos are ordered into a **chain**, highest precedence first:

1. **Repos' own attested `consumes` edges** (`metadata/provisional_pins.json`, see `docs/design/repo.md`) win. A repo that states its own position outranks whatever the local config guesses.
2. **`consumes` in the config file** orders repos that publish no edge.
3. **`priority`** (descending) orders repos that no edge relates.

**Local pins sit above the whole chain.** `/etc/pkg/pins.d/*.toml` is a pin source ranked above every configured repo and every pin tier, `--provisional` included; see "History, rollback and local pins" below.

A consumed repo can never outrank its consumer, regardless of priority. Dangling edges, cycles, duplicate names, `url` without `tuf_root`, `url` together with `path`, and `path` together with `tuf_root` (a path repo is read unverified, so an anchor there would promise a check that never runs) are refused rather than silently ordered.

## Managing repos: `pkg repo`

Hand-writing a drop-in means knowing the repo's name, inventing a priority, picking a path for the trust anchor, and fetching that anchor by hand. `pkg repo` does all four from the base URL alone, and refuses to do the one part that cannot be automated.

```
pkg repo list [--all] [--trust]
pkg repo add <base-url> [--name <n>] [--fingerprint <sha256>] [--priority <n>]
                        [--consumes <repo>]... [--allow-mixed-stream]
                        [--disabled] [--dry-run]
pkg repo remove <name> [--keep-anchor] [--force]
pkg repo enable <name> [--force]
pkg repo disable <name> [--force]
```

### `add`

`pkg repo add http://host:8082/Common/` derives everything it can and verifies before it writes anything:

1. **Name** is the name the repo states for itself in its signed pin file (`metadata/provisional_pins.json`), read during the live check below; only a repo that states none falls back to the last path segment of the base URL (`Common`). `--name` overrides both. The URL is a poor identity: `/Sandcastle/Base` and a flat `/Base` both end in `Base`, and the wrong name picks the wrong anchor filename and drops the attested edge. A URL with no segment is refused before any network when no `--name` is given; a name that is not a safe filename component, or one already configured, is refused -- rename or `remove` first.
2. **Anchor** is the repo's newest root. `add` fetches `<base>/metadata/1.root.json` and walks `2.root.json`, `3.root.json`... the way a client refreshes (`pkg_fetch_blob::fetch_root_chain`): each hop must be exactly one version newer and signed by the previous root's root keys, and the first absent version ends the chain. The newest root is what gets pinned, so a new machine never starts from a root that a retired key could still sign a successor to. Self-verification and the hop checks prove consistency, never identity.
3. **The anchor is checked against the live repo** by building a TUF client on it and running a full `refresh()` -- timestamp -> snapshot -> targets. An anchor that does not verify the repo's own metadata chain is refused before the operator is asked anything, so the confirmation is never spent on a repo that could not work anyway.
4. **Stream.** A repo that attests a product line (`stream` in its pin file) is refused when an enabled repo here is in a different one, naming it: mixing lines resolves packages across builds never tested together, and refusing here, before anything is broken, beats refusing at resolve time mid-migration. `--allow-mixed-stream` admits it for a migration window. A repo in no stream never conflicts. The attested stream is recorded in the drop-in.
5. **`consumes` is taken from the repo's own attested edge** (`metadata/provisional_pins.json`), filtered to repos that are actually configured on this machine -- writing an edge to an absent repo would make every later `pkg` command fail with a dangling-consume error. `--consumes` overrides, and is validated against the configured set the same way.
6. **`priority`** defaults to the highest configured priority plus 10, so a repo added later sits above the ones already present. The drop-in is named `<priority>-<lowercase-name>.toml` and the anchor `<repos-dir>/../<lowercase-name>.root.json`, matching what the image bake writes.
7. **Confirmation, then write.** Both files are written with the atomic-rename helper only after the operator confirms. An anchor path already holding a different root is refused as a re-pin, not an add, unless that root walks forward to the one being pinned -- the same repo, rotated since `remove --keep-anchor` kept its anchor -- in which case the file is kept as it is, since its content keys the rollback floor. A refused file no configured repo uses is named as a leftover to delete.

**The trust anchor cannot be authenticated by fetching it.** The bytes arrive from the very server they would authenticate; these base URLs are routinely plain `http://`, so a MITM hands back its own root and every later check verifies happily against it. `docs/design/trust.md` requires the root to arrive "already trusted", and `docs/design/federation.md` puts the handoff in a human's hands. So:

- **`--fingerprint <sha256>` is the authenticated path.** The operator supplies a root's sha256 from a channel independent of this fetch; a mismatch is a hard refusal that writes nothing, checked right after the walk and before anything the repo attests is read, so a substituted anchor is reported as one rather than as whatever name or stream error a forged pin file provokes. No prompt -- the comparison already happened. It may match any root in the walked chain, not only the newest: matching version k authenticates k, and every later hop is signed by the one before it, so a fingerprint published for one root version keeps working after the next rotation. The plan says which version it matched.
- **Without it, `add` is trust-on-first-use and says so.** It prints the anchor's sha256, key ids, threshold, roles and expiry under an explicit warning, and requires an interactive `y/N`. **`--yes` does not bypass this** -- a script pinning whatever the network returned is exactly the failure mode the doctrine names. Non-interactive add (`--json`, no TTY, CI) requires `--fingerprint`.
- **`--dry-run` previews.** It runs every check and prints the fingerprint without writing, which is also how an operator gets the sha256 to compare out-of-band.

### `list --trust`

Adds, per repo with a `tuf_root`, what the machine actually trusts, to compare against the published fingerprint:

- **anchor**: the anchor file's root version and sha256, read locally.
- **seen**: the newest root version this machine has recorded for the repo (`trust_state`), also local.
- **current**: the repo's newest root, walked from the anchor over the network with the same hop checks as a refresh, with its version and sha256. A walk that fails is reported on that row, never hidden; the rest of the listing still prints.

`--json` carries the same fields. Without `--trust` the listing stays offline.

### `remove`

Removes the drop-in and, unless `--keep-anchor`, the anchor file it named -- but only when no other configured repo points at that same anchor. It also forgets the repo's rollback floor (`trust_state`, keyed on the URL and the anchor's content) and the roots past the anchor a refresh kept beside it, with the same two exceptions: `--keep-anchor` keeps the floor with the anchor, since re-adding that anchor is the same trust relationship; and a floor another drop-in still uses -- same URL, anchor with the same content, as after adding a URL under a new name and removing the old one -- is kept, because for a repo with far-future expiry the floor is its only replay defence. A repo that other configured repos `consumes` is refused by name, listing the dependents, since removing it would leave dangling edges that break every later command; `--force` overrides. Prompts unless `--yes`. A name carried by more than one drop-in is refused, listing the files, as for `enable`/`disable`.

### `enable` / `disable`

Flips one drop-in's `enabled` and nothing else -- url, anchor path, priority and `consumes` survive untouched, so parking a repo costs nothing to undo and never re-fetches or re-pins an anchor. Toggling to the state a repo is already in is a no-op, reported and exit 0, not an error. No confirmation: the change is trivially reversible and its whole point is being cheap.

Both refuse a flip that would leave a chain no later command accepts, because the damage does not surface here -- a dangling edge refuses the *next* `pkg` command, far from the change that caused it. `disable` refuses while another enabled repo `consumes` the target, naming the dependents; `enable` refuses when the repo's own edge points at one still parked, or when it would produce two enabled repos of the same name. The check simulates the post-flip set and runs the real orderer, so cycles and duplicates are caught alongside dangling edges. `--force` applies anyway and genuinely does break the chain until it is fixed.

A name carried by more than one drop-in is refused rather than guessed at, listing the files.

### `list`

The **configured** chain, highest precedence first, as `repos.d` describes it -- name, priority, enabled, url or path, anchor path, consumes. `--all` includes disabled repos. This is deliberately offline: the runtime order can differ, because attested edges fetched from the repos themselves outrank the config's (see the chain rules above).

## Resolution and convergence

- **Position decides, not version.** The first repo in the chain that pins a name answers for that name. A repo that deleted a package has no pin and so no answer; its archived copy never wins by sorting higher.
- **Shadowing is name-level.** Every subpkg of a name comes from the one repo that wins that name. Subpkg-level fall-through would assemble a package from two repos at two different builds.
- **Convergence is identity, not comparison.** `upgrade` asks whether the installed artifact *is* the one the pin names, comparing payload digests -- never whether it is newer. Moving between repos at an identical N-V-R is real work; a rebuild that reproduced identical bytes is not; a downgrade needs no special case. See `docs/design/repo.md`, "The pin is a named pointer".
- **A subpkg the winning pin no longer carries is removed**, since its files belong to a superseded build -- but only when the winning repo demonstrably carries the pinned build without it. A repo that cannot answer for the name at all is a reason to hold.
- **Names no repo in the chain pins are held and reported**, never guessed at or dropped.
- **A name published in a manifest schema newer than this pkg reads stops the command** (`docs/design/manifest-schema.md`). The remote index reads `metadata/resolve-index.v2` when the repo publishes it, else v1; a v2 stub, or a `pkg-meta` that fails with `SchemaTooNew` on the per-manifest path, marks its name incomplete with that schema (`ChainRepo.incomplete`, kept through the index cache). While the chain carries any such name, nothing is installed or upgraded from it: `upgrade`, `upgrade --to`, `stage-update`, `install` and `offline bundle-create` refuse before planning (`refuse_needs_newer`), naming every such package and the fix. The only exception is a command scoped to `pkg` itself, refused if `pkg` is unreadable and, `--force` or not, if its plan touches any unreadable name (`ApplyRun.untouchable`). Every command reading the chain prints one `needs a newer pkg ... -- run: sudo pkg upgrade pkg` line, once per process (`NeedsNewer::report`); when the pinned `pkg/bin` is the installed one, the line and the refusal say no such pkg is published yet instead. The cheap `check-update` tier learns the same names from each pin's `"schema"` key (`PinChain::needs_newer_pkg`), and in both tiers lists only `pkg` while they exist, failing when no newer `pkg` is published. Never a partial upgrade around such names. Transaction results never list the running pkg's own pid as needing a restart.
- **A repo can require a newer pkg (`min_pkg`).** A pins file's top-level `"min_pkg": "x.y.z"` (no release; by convention `x.y.0`) is a floor on the running pkg's own version (`version_stamp::VERSION`, first three components; unparseable counts as below every floor). Missing means no floor; the chain's floor is the highest any repo states (`RepoChain::min_pkg`, `PinChain::min_pkg`); a malformed value fails the chain build naming the repo. Below it, `NeedsNewer` carries the floor as the stop rule's second reason: the same refusals, the same `pkg`-only exception, the same once-per-command line (`needs pkg X or later (this is Y) [repos] -- ...`), the same `check-update` answer in both tiers. A bare upgrade goes pkg-first when the chain pins a pkg at or above the floor. The producer side is not built yet ([`docs/design/manifest-schema.md`](../design/manifest-schema.md), "A floor on pkg").
- **Upgrading pkg converges its runtime closure and proves the result runs.** A command scoped to `pkg` resolves the pinned `pkg` as a fresh install against the chain and converges every installed subpkg of every name in that closure (`runtime_closure_names`): its libraries are bare-soname providers whose requires carry no floor, so a plan for `pkg` alone would keep an older glibc under a `pkg` built against a newer one. Any transaction on `/` that installs or upgrades `pkg/bin` -- upgrade, install, rollback, offline and bundle apply -- goes through `PkgSwap`: the old binary is copied to `<state>/pkg.previous`, and after the commit the new `/usr/bin/pkg history` has to succeed; if not, the still-running old process undoes the transaction through `rollback::run_at` pinning `pkg` alone, and if that undo cannot run puts the saved binary back directly. A self-upgrade whose closure holds an unreadable name is refused. The stop rule and the published-`pkg` question read the repos beneath pins.d. Smoke-tested for real in `tests/self_upgrade_smoke.rs` (ignored by default: gcc, strip, unshare).
- **A bare upgrade upgrades pkg first when it cannot read the chain.** While the chain publishes a name this pkg cannot read, or a `min_pkg` above it, and pins a `pkg` build other than the installed one (`pkg_first_due`), bare `upgrade` runs the scoped self-upgrade as its own transaction -- closure, `PkgSwap` and all -- and then `execve`s the new `/usr/bin/pkg` with the same arguments and `PKG_UPGRADED_FROM=<version-release>`, which plans and applies the rest and never does the step again. A failed step stops the command; a failed exec says pkg was upgraded and to rerun. `--dry-run` prints the first step's plan and says the rest is planned by the new pkg; under `--json` that plan carries `"pkg_first": true`. A plain pkg release moves in the same transaction as everything else. Scoped upgrades, `--to`, `install`, `rollback`, `offline` and `stage-update` never do it ([`docs/design/manifest-schema.md`](../design/manifest-schema.md)).
- **Bare `upgrade` is the install side of converge.** Besides converging every installed subpkg, it re-expands every selection root against the chain -- set roots to their current members, bare names to their runtime subpkgs at the winning pin plus `[install] include_subpkgs`, coordinates to that subpkg -- and installs, at its pin, whatever that names and is not installed. It only adds; the removal side is `autoremove`. A root the chain cannot answer (an undefined set, an unpinned name, a coordinate the pinned build no longer carries) is held and reported, and the upgrade proceeds: skipping an addition acts on nothing. A scoped `upgrade <name>` never installs a fresh name. `stage-update` stages the same plan.
- **`upgrade --to <file>` converges onto one build, not onto the chain's pins.** The file is a pins file or a build's `image.json`, told apart by content. One transaction leaves every `(name, subpkg)` it names installed at exactly its digest -- up, down, sideways at an identical N-V-R, or fresh -- and touches nothing it does not name: an installed package outside the file is neither upgraded nor removed, and one the pinned set would leave with an unsatisfied require is refused by name (`--force` overrides and reports it). The digests only select. Each entry is looked up by its exact label -- `(name, subpkg, version, release)` at that digest -- in the chain's current sets first and, for the entries still missing, in the superseded history of those names alone; a build at the same digest under a different label is accepted only when no configured repo serves the label at all. A reproduced subpkg carries one digest under every release that rebuilt it, and adopting a newer label for it strands a sibling's `=<version>` require on the label the file named. Whatever is used verifies through the configured chain exactly as for a plain `upgrade`, and a digest no configured repo serves is refused by name. A freshly installed entry is recorded as a `name/subpkg` selection root, so `autoremove` does not take back what the build put there. Excludes positional names and `--provisional`.

### Subpackage expansion

- **A bare name means the package's runtime content**: every subpkg the winning repo carries for that name, minus build-derived output (`debug`, `debugsrc`, `source`, `man`, `doc`, `info`, `lang`), development content (`dev`, `staticdev`), `server`, compiled locales (`locale`), and the interpreter classes (`python`, `perl`, `bash`, `lua`; [`docs/design/naming.md`](../design/naming.md), "Interpreter-requiring scripts"). There is no `main` subpkg to default to -- `bin` is a content class, and plenty of packages ship none.
- **`server` is never automatic.** A listening daemon changes what the machine *is*, so installing samba for `smbclient` or openssh for `ssh` must not also land `smbd` or `sshd`. Name it (`openssh/server`) or add `server` to `[install] include_subpkgs` to opt a machine in wholesale. This is what makes a recipe's server split worth doing: before it, the bare name took the daemon straight back ([`docs/design/naming.md`](../design/naming.md), "Server daemons").
- **An explicit `name/subpkg` is validated against the repo**, never passed through: a subpkg the winning repo does not carry is refused by name, listing what is on offer, rather than becoming a zero-candidate resolver goal.

## `--force`

One flag, one meaning -- "I know, do it anyway" -- on every mutating verb (`install`, `upgrade`, `remove`, `autoremove`). The rationale for refusing to grow an RPM-style family of `--nodeps`/`--replacefiles`/`--oldpackage` switches is in [`docs/design/install.md`](../design/install.md), "The one override". The CLI-facing rules:

- **It covers resolution and apply alike.** The operator does not know, and should not have to know, which layer refused: the same `--force` drops an unsatisfiable dependency edge at resolve time (`PlanOptions`) and overrides a GC blocker at apply time (`ApplyOptions`). Every mutating command passes it to both. A `--force` honored by only one phase is a bug, not a scope.
- **What it will not do is name a package that does not exist.** Force proceeds past refusals about *consequences*; it cannot invent an artifact. A misspelled name, a pin naming a build the repo lacks, and a `Hold` all still refuse -- see [`pkg-resolve.md`](pkg-resolve.md), "Forced resolution", for the full line.
- **The damage is printed before the prompt, not after the fact.** Relaxed dependency edges appear in the plan output, so the operator confirms a closure they have seen described as incomplete. GC blockers are reported at apply time, live rather than from the stale planning-time snapshot.
- **It prompts.** `--force` is what *makes* an otherwise-quiet `install` or `upgrade` confirm, at every `confirm` level but `none`; only `--yes` waves it through. Forcing and not-asking are two decisions and take two flags.

## Sets

A `+name` spec is a **set**: a named, unversioned member list resolved against the chain. Full semantics in [`docs/design/package-sets.md`](../design/package-sets.md); the CLI-facing rules:

- **Union across the chain, not shadowed.** Every repo's `sets.json` that defines `+name` contributes members; the CLI unions them, then resolves each *member* through the ordinary position-decides pins chain above. Set union and package shadowing are orthogonal. Scalar metadata (`description`) comes from the highest-precedence repo.
- **The unmap is version-blind until the last step.** Reading `sets.json`, unioning, expanding nested `+sets` (cycle-checked), and flattening to a member list involve no version knowledge. Only then does each member go through the pins chain and into pkg-resolve. A set with no definition in any repo is an unknown-set hard error; a *member* with no pin is held-and-reported like any other unpinned name (fatal only under `--strict` / compose).
- **A member may narrow to one subpkg.** `vim` means the package's whole runtime content, `vim/minimal` means that subpkg alone -- the same `name/subpkg` token the CLI already accepts as a spec, and the two are different selections that never dedup each other. The package name still resolves through the chain (position decides, whole names shadow); the coordinate only picks a subpkg out of the winner. A coordinate whose winning repo ships no such subpkg is held-and-reported like an unpinned name, not a hard error.
- **`+name` is a selection root, re-expanded every converge.** `install` records the intent `+name`, never the frozen expansion; each converge re-derives membership from the current `sets.json`, so producer-side edits reach the system with no per-machine action. A set root whose `sets.json` is unreachable **holds that root's converge** rather than treating the set as empty -- never orphan on absence of information.
- **`+name` never takes an `@repo` suffix.** A set is inherently a chain-wide union; `+dev-tools@Common` is a grammar error, not "Common's slice." See [`docs/design/naming.md`](../design/naming.md) and package-sets "Grammar".
- **`remove +name`** drops the set root and removes what the set pulled in that neither a remaining root nor any installed package outside the set still needs -- the mirror of `install +name`. It never takes an orphan the set did not reach; that is `autoremove`'s job. **`install <member>`** promotes an already-present member to an explicit root ("mark manual"), the escape valve for keeping a package after it leaves a set.
- **`remove <name>` drops every package root the removal empties** -- the name's bare root once no subpkg of it is left installed, any coordinate root whose subpkg went, and the roots of dependents `--cascade` took -- so no root is left for a bare `upgrade` to reinstall. A bare root survives while any of its subpkgs remains. Naming a root that is not installed drops it rather than refusing: it is the one handle on a dangling root.
- **`list` reads the listing through the roots by default.** A machine installed from `+sys` is mostly `+sys`, so the listing collapses every row an installed root accounts for into one `+set` row and leaves what the sets do not explain. The complement of `list-sets`, which asks how much of each set is installed rather than how much of the installed list each set explains. Coverage follows the same expansion `install` used, so a bare member covers the package's runtime subpkgs and a `name/subpkg` member covers that subpkg alone -- a `dev` or `man` row the set never asked for stays visible, which is the point. A root the chain no longer defines still gets a row carrying the reason.
- **Coverage credits, it does not subtract.** A row two sets both name is credited to both and hidden once, so a `+set` row reports the same `installed/total` member fraction `list-sets` prints for that set -- the two commands cannot disagree. The fractions therefore do not sum to the rows the collapse removed; that is the price of each number being a fact about its own set rather than about claim order.
- **Labelling reads are cache-only.** The repo column, the set overlay, the installed view of `list-sets` and the chain column of `pin` decorate a question about `/var/lib/pkg`; they do not decide what to install. So `repo_owners`/`repo_sets`/`label_pin_chain`, and the consume edges that order them, read previously-verified bytes from the metadata cache and never ask the repo: the newer of the user's cache and the system's (`/var/cache/pkg/metadata`, readable by everyone, kept current by root's commands), by timestamp version under the same signers, the system's across a rotation. A chain build writes the pin and set files through the cache for this reason. Only when neither cache holds a repo's pin file is the network asked, once, fail-fast, filling the user's cache; unreachable then warns and the label reads `-`. A target missing beside a cached pin file is one the repo does not publish. Labels can lag a roll until a command that goes online runs. A timestamp GET per repo made `pkg list` 3.4s online, and with no route each one paid the full retry backoff: 57s offline.
- **Repo clients fail fast until the repo answers.** Every TUF client the CLI builds uses `with_fail_fast`: the first transport error before any HTTP response is final and every later request on that client fails at once, so a command that needs the chain fails in well under a second with no route instead of spending 7s of backoff per request. Once the repo has answered, the full retry budget applies again.
- **`--collapse` is an ordered knob, not a pair of booleans.** `roots` (the default for the installed listing) > `sets` > `main` > `none`, each subsuming the one below. JSON is always the flat per-subpkg list and always carries `covered_by` plus the set summaries, because attribution never removes a row and so must not depend on how a human wanted the output shaped. `--all` defaults to `main` -- your selection roots explain your machine, not the chain's catalogue -- and refuses `roots` outright rather than degrading it, since there is no honest answer for it over a catalogue nothing was installed from.
- **The two upper notches belong to `list` alone.** `sets` and `roots` explain an *installed* set from the selection roots that produced it, and no other listing is holding that question: a transaction plan, a compose closure and a search result are about packages. Asked of one of those, they are refused by name, for the same reason `--collapse=roots --all` is -- degrading them to `main` would report a collapse the operator did not get.

## Local builds: `pkg build`

The contributor entry point: build a recipe directory on your own machine and get a signed local repo out, installable with the ordinary verbs and bundleable into a `.pkgtar`. It is not the verifying replay -- that is `pkg provenance rebuild`, which runs no policy and replays a published build's pinned inputs ([`docs/design/buildroot-attestation.md`](../design/buildroot-attestation.md)). `pkg build` runs the policy against whatever the chain resolves today and produces a new artifact.

```
pkg keygen [--force]
pkg build <recipe-dir> --out <repo-dir> [--with <spec>]... [--trust-key <hex>]...
                       [--work <dir>] [--keep] [--replace] [--cache-size <size>]
```

- **A build needs a key, and `pkg build` never invents one.** The key lives at `$XDG_CONFIG_HOME/pkg/build.key` (`~/.config/pkg/build.key`): 32 raw Ed25519 seed bytes, mode 0600, the same format `pkg sign --key` reads. `pkg build` refuses without it and names `pkg keygen`, which writes it and refuses to overwrite one without `--force`. A throwaway per-build key would make every build a new, unrelated trust root; one key per contributor is what lets a consumer pin a repo once.
- **The buildroot resolves from the configured chain.** The sysroot is assembled from the same repos `pkg install` uses -- configured `repos.d`, or `--repo-url`/`--tuf-root` -- never from the host's `/usr`. Its goals:
  - the published **`+build`** set -- the build floor;
  - **`+build-<probe>`** for the recipe's winning probe, when the chain defines one (`+build-rustcrate`, `+build-pep517`); a probe with no set needs nothing past the floor;
  - `[build_deps] needed` -- the compile-against deps -- and `--with` specs;
  - `[build_deps] host_only`;
  - `elfutils` whenever the build strips, as the dispatcher adds it.
- **The subpkgs a bare name takes follow the dispatcher, not install.** A bare `+build` or `+build-<probe>` member means host content (`bin`, `data`, `lib`), never `dev`, because the floor and probe tools are executed, not compiled against -- the `[floor].base` rule, so the dispatcher can read the same set. A bare `[build_deps]` name (`needed` and `host_only` alike, as the dispatcher's build-dep pass treats them) or `--with` spec means every build-relevant subpkg (all but `debug`, `debugsrc`, `source`, `mod`, `man`, `info`, `doc`, `lang`), `dev` included. A `name/subpkg` coordinate is taken verbatim, which is how the floor opts in `glibc/dev`.
- **The closure is over runtime `Requires`** (`ResolveMode::Build`), resolved by named pointer like any artifact build, and a member no repo pins is fatal, as for compose.
- **And over pkg-config `Requires:`, as on the farm.** Explicit `pkgconfig:<module>` build deps and the `.pc` requires of the declared deps (`needed`, `host_only`, `--with`; never the floor or the injected `elfutils`) resolve through `pkg_sysroot::pkgconfig_closure`, and the providers join the goals before one more `ResolveMode::Build` resolve. So a recipe naming `curl` or `gtk3` gets the `.pc` chain `pkg-config` needs, exactly as the dispatcher's worker stages it (docs/design/dependency-kinds.md).
- **The sysroot is composed, not installed.** compose-fhs materializes the closure at `<work>/sysroot`, verifying every manifest's signature against the keys that signed this system's installed packages, the contributor's own build key, and any `--trust-key`. The set is flat: any of these keys is trusted for any name. That is deliberately looser than `pkg offline upgrade`, which scopes an installed key to the names it signed: a local build chains earlier local builds, bundles and path repos, so the build key that signed `foo` into a local repo has to vouch for `foo` in the next build without `foo` being installed. The sysroot is scratch that the build reads, not a system that is upgraded. `/etc/passwd` and `/etc/group` are generated from the floor's own `sysusers.d` by the host's `systemd-sysusers --root`, as the dispatcher's worker does.
- **One build, no reproducibility gate.** The build runs the canonical `pkg-build` phases once. Proving reproduction is the farm's job and `rebuild`'s.
- **The output is a real repo.** Every subpackage is published into `--out` through repo-server, manifests and TUF metadata signed with the build key; the first build writes `metadata/1.root.json`, and that file is the trust anchor a consumer pins. The repo's provisional pins name the built N-V-R, so the chain resolves it like any other. A second build of the same N-V-R with different bytes is refused, as a published repo must -- bump `release`, or pass `--replace` to retract the old build first.
- **Using the output means chaining it.** A `repos.d` drop-in with `path = "<repo-dir>"`, above the distro repos and `consumes` the one it builds on, makes `install`, `compose` and `bundle create` resolve through it like any repo -- its payloads read locally, the rest fetched from the chain. A `.pkgtar` of a local build needs no drop-in: `pkg bundle create --from-repo-dir <repo-dir> --output <file>` puts the repo on top of the configured chain for that one command and reads its roots from `<repo-dir>/metadata`. The bundle's own TUF metadata is signed at bundle time with the build key (or `--sign-key`) and lists every manifest the bundle carries, so a bundle spanning the chain installs with its dependencies visible; copying the source repo's `targets.json` instead would leave them unlisted. With no `--closure`, the roots are everything the output repo currently ships -- every pkg-meta its signed `targets.json` lists, every subpkg -- so the unit of "what goes in the bundle" is the repo dir; leaving something out means building into a separate one. **A bundle carries what it names and nothing else**; `--full-closure` adds what those packages need at runtime from the rest of the chain, for a bundle that must install where none of it exists. The default is the other way because handing over a 40 KB package should not ship the distribution's libc behind it. Each root must resolve through the chain to exactly the build `targets.json` signs -- the pkg-meta digest, not the N-V-R, since two repos routinely carry one N-V-R with different bytes -- and is refused by name when the repo is not in the chain or a higher repo shadows it. Dependencies come from the rest of the chain, because a bundle is a closure and the output repo alone cannot supply the libc its packages need.
- **Downloads outlive the build.** Two content-addressed caches sit outside the scratch tree, so a retry, a release bump or the next recipe does not fetch again what an earlier build already pulled: `$XDG_CACHE_HOME/pkg/blobs` (`/var/cache/pkg/blobs` as root) holds buildroot payloads in the repo `data/<xx>/<yy>/<sha256>` layout, and `$XDG_CACHE_HOME/pkg/sources` holds upstream source archives as `autobuilder_core::fetch` addresses them. Only payloads that crossed a network are kept; a payload served from a local repo dir is already on disk and is read in place. A payload is written to a unique temp file as it streams into the sysroot, hashed on the way, and renamed into place only when the whole body arrived and its SHA-256 matches the digest it was asked for, so a torn or wrong download never becomes a hit and two concurrent builds never corrupt each other's entry. A hit is re-hashed before it is served, and a mismatch is dropped and fetched again rather than failing the build. Integrity never rests on the cache: extraction verifies every payload against its signed manifest whichever store produced it. The two caches share one budget, `--cache-size` (default 10 GiB; suffixes `K`, `M`, `G`, `T` in powers of 1024; `0` keeps nothing): after every build, successful or not, the least recently used entries go until the total fits. A hit refreshes an entry's mtime, which is what "recently used" reads. The staged-blob cache of `pkg stage-update` is still consulted first when it exists, and is never written by `pkg build`.
- **Scratch lives on disk, not `/tmp`.** Sysroot and build tree go under `$XDG_CACHE_HOME/pkg/build/<name>-<version>-<release>` unless `--work` names another place. They are removed after a successful build unless `--keep`, and kept after a failed one so it can be inspected. Because removal takes the whole tree, a `--work` directory must not exist, be empty, or be one pkg made (it carries a `.pkg-work` marker); anything else is refused before it is touched.

## History, rollback and local pins

Specification: [`docs/design/history.md`](../design/history.md). The CLI-facing rules:

- **Every mutating command passes its context down.** `kind` is the subcommand (`install`, `remove`, `autoremove`, `upgrade`, `upgrade-to`, `rollback`, `bundle-install`, `offline-apply`, `roots`), `command` the argv as invoked, `user` and `sudo_user` from the uid and `SUDO_USER`. Root changes go into the transaction through `ApplyOptions.roots`, not through a separate `update_roots` afterwards. The completion line names the record: ``Transaction complete: 4 installed, 1 removed (#48, see `pkg history info 48`)``.
- **pkg-cli prunes, nobody else does.** After each transaction it commits, it prunes history to `[history] keep_records` / `keep_snapshots` from `pkg.toml(5)` (defaults 1000 / 50).
- **`history` is unprivileged and read-only.** It reads through `open_readonly`, renders times in UTC as records and the log carry them, flags a broken `state_before`/`state_after` chain where it sits, and flags a live state that differs from the newest record. `--package` filters to records touching a name. `export` renders a snapshot as an offline `PinsFile` (current chain and signer keys filled in from this system), consumable by `upgrade --to` and `offline bundle-create`.
- **`rollback` is one exact converge.** Target: the state before the newest record, or after `--to <seq>`. Leaves every target entry at its digest, removes every subpackage the target does not name, sets the roots to the target's. Builds are found as `upgrade --to` finds them; a target entry no configured repo serves refuses the whole rollback by name before anything changes. Live state not matching the newest record refuses too. Prompts at the `destructive` confirm level, honours `--dry-run` and `--force` (removal blockers only). The output says once that files are reverted and system state (triggers, migrated data) is not.
- **`rollback` pins by default.** Every name whose target build differs from the chain's current pin is written to `/etc/pkg/pins.d/rollback-<seq>.toml` from `ApplyOptions.before_commit`, `<seq>` being the rollback's own record. `--transient` writes nothing and reports how many names the next `upgrade` will move forward again. A rollback to before an earlier rollback removes that rollback's pins file and says so. Any other pin that conflicts with the target refuses the rollback, naming it.
- **pins.d is read with the chain.** One name, one pin across all files, else refused naming both. A `rollback-<seq>.toml` whose record says it never committed is ignored with a warning, and deleted by the next `pin` or `unpin`. A pin decides the build of an installed name; it does not install, root or keep anything. A pinned name whose build no configured repo serves is held and reported, never unpinned.
- **Nothing walks past a pin, not even `--force`.** `install name=<nvr>`, `upgrade --to` and `rollback` refuse to move a pinned name off its pin, naming the pins file. `unpin` is the way through.
- **Pins are loud.** `upgrade` and `check-update` report every pinned name whose chain build differs as `held by pin`, with both labels and the file; those do not count toward `check-update`'s exit 100. `list` shows `pins.d` as the repo of a pinned name. `pin` with no names lists each pin, its file, origin, and how it compares with the chain.
- **`pin <name>` holds at the installed build** into `/etc/pkg/pins.d/local.toml`, all installed subpackages' digests recorded. A name not installed is refused. `unpin` removes a name's entry wherever it is and deletes a file it empties.

## Offline updates

`pkg offline` updates a system with no route to a repository, as a round trip on removable media: the air-gapped system exports its pins, a connected system turns those into a delta bundle, and the first applies it. Full specification in [`docs/design/offline-update.md`](../design/offline-update.md); the CLI-facing rules:

- **The pins file carries payload digests, not just N-V-Rs.** Convergence is identity against the pinned artifact's bytes (see "Resolution and convergence" above), so a rebuild at an unchanged N-V-R is real work that a version comparison cannot see.
- **The delta is decided on payload digest, per package name, and ships every resolved subpkg of a moving name.** Digest alone, because that is the rule `pkg upgrade` converges by: a release bump that reproduced byte-identically is not work, and an N-V-R-aware test would re-ship it on every round trip forever. Goals are one per installed subpkg, never the chain's full subpkg set for a name -- a system does not have the `dev` and `doc` it never asked for, and an upgrade would not install them. A pin names a name, and the receiving side derives the bundle's pin map from the bundle's own contents -- so a half-shipped name would read as a build that sheds the missing subpkg, and the untouched sibling would be removed.
- **A name the bundle does not carry is untouched, not held.** Absence from a delta means unchanged. This is the one place the held-and-report rule does not apply, and the reason the command exists rather than being `bundle install` plus `upgrade`.
- **The trust anchors come from the system's own installed state, one name at a time.** A bundle crosses the gap with no TUF transport behind it and `root.json` never travels inside a `.pkgtar`, so the per-manifest signature is the only trust left -- but every installed manifest records the key that signed it (one per repo in practice), so the system already holds those anchors and the ordinary update needs no flag. A key is trusted only for the names it already signs here, as online name ownership would have it: Common's key cannot replace Base's glibc through a bundle. A name new to the system is accepted from a key that, in the same bundle, signs names it is trusted for -- a split-out subpackage or a new dependency from the same repo. `--trust-key` is for what genuinely is a new decision: a rotated key, an unfamiliar repo, a key crossing into another repo's names, or a bare system with nothing to learn from; it trusts that key for every name for the run. The pins file records the set too, but only so `bundle-create` can predict a refusal while it is still fixable -- the file crosses the same untrusted media as the bundle, so it never confers trust.
- **Nothing is extracted to disk.** The bundle's manifests become an index and its blobs a store, both in memory, so an air-gapped system never accumulates superseded N-V-Rs. `pkg bundle install` works the same way -- it installs, it does not leave a repository behind.

## Installing a bundle: `pkg bundle install`

A `.pkgtar` arrives as a file and installs onto *this system*, recorded in pkg-state like any other install, so `pkg remove` and `pkg autoremove` see it afterwards. It is `pkg install` with the bundle standing in for the chain.

- **The bundle is the index and the store.** Its manifests become a `RepoIndex` and its blobs a `PayloadStore`, both in memory; nothing is written to a repository directory. A bundle carries exactly one N-V-R per id by construction, so that index needs no pointer discipline of its own.
- **What gets installed is the bundle's base names, expanded the usual way.** Every manifest states its `name` and `subpkg` separately, so the names fall out of the bundle itself. Each becomes the runtime content of that name (plus whatever `[install] include_subpkgs` adds), exactly as `pkg install <name>` would: a bundle carrying `hello/bin`, `hello/debug` and forty-six `hello/lang/*` installs `hello/bin` and leaves the rest available but uninstalled.
- **`--spec <spec>` narrows it** to the given specs, in the grammar of the rest of the CLI (`name`, `name/subpkg`), resolved against the bundle rather than the chain. **`--full-closure` installs every manifest the bundle carries**, debug symbols and translations included -- the "I want all of it" case, symmetrical with `bundle create --full-closure`.
- **Trust is the per-manifest signature**, checked before anything is planned, against the key that signs that name on this system (or `--trust-key`); `root.json` never travels in a bundle. The rules and the reasoning are the same as `pkg offline upgrade`, and the code is the same code ([`docs/design/offline-update.md`](../design/offline-update.md), "Trust").
- **The apply path is shared with `install` and `upgrade`** -- same plan, same confirmation gate, same transaction, same triggers, same staged-blob reclaim -- so a bundle install cannot drift into answering those questions differently.
- **A bundle is not a repository.** If a persistent one is wanted, the bundle's internal layout *is* the repository layout ([`docs/design/format.md`](../design/format.md)), so unpacking the tar into a directory yields one; the client does not write repositories.

## Client caches

Both caches save round trips and parsing, never verification.

- **Manifests** (`targets/`) are keyed by the sha256 the verified targets metadata names. A pkg-meta is immutable once published, so the same address holds across every snapshot roll, and cached bytes are re-hashed against the fresh view before parsing. Cache or network, a manifest reaches the index only by matching a hash out of signed metadata.
- **The parsed index** (`index/`) has two keys. The *lineage* key names the slot, one per repo per facet, so a rolled repo overwrites its entry instead of leaving an orphan behind every publish. The *exact* key, stored in the entry, says what it was built from and must change whenever any byte of any input manifest would: for a remote repo it is the signed `targets.json`/`current.json` entries, for a local published repo its pointer file plus `targets.json`. A local tree with no `targets.json` is re-walked every time rather than keyed on something weaker. When the exact key moves, per-manifest reuse tokens keep what did not change, so one publish into a 19,000-manifest repo costs one parse. The entry's body digest is unkeyed, which is why root never takes its cache directory from the environment.

Artifact builds (`compose`, `bundle create`) read the repo's current set through the pin tiers and never walk `pkgs/`: the walk indexes everything ever published, and once put `coreutils/lib 9.7` beside `coreutils/bin 9.11` in an image, which then fought its own first update. A pointerless repo holding one name at several N-V-Rs is refused by name, not resolved by picking a maximum.

## Encrypted installs: the passphrase on stdin

A descriptor with `[disk] encrypt_root = "luks2"` (`docs/design/images.md`) makes `pkg compose --target <device>` read the volume passphrase from stdin. The contract, which live-install's privileged path is built on:

- **Read once, first.** stdin is read to EOF right after the descriptor is parsed and checked, before any repo fetch, download or write to the target, and fd 0 is then reopened on `/dev/null`. Nothing in pkg reads it again, so a pipe filled once by the caller is consumed exactly once and a second reader gets EOF.
- **Refused, never guessed.** A tty on stdin is refused (no prompting: a compose runs unattended, and a prompt would hang a caller with no terminal); so are an empty read, more than 512 bytes, and any NUL, CR or LF byte. A trailing newline is refused rather than stripped: cryptsetup's `--key-file=-` keeps it, nobody can type it at the boot prompt, and the disk would never unlock. A failed read touches nothing.
- **Never in argv, the environment, a file or output.** No flag or variable carries a passphrase, and none is accepted. It is never logged at any `-v` level, never in `--json`, never in an error message, and never in the staged tree.
- **Held only as a secret.** Read straight into compose-disk's `Passphrase`, a fixed-size buffer wiped on drop with no `Clone`, `Display` or serde and a `Debug` that prints nothing, and handed over as `RootEncryption`. It is not mlocked: compose-disk forbids unsafe code, and the live medium swaps to no disk. The process sets `PR_SET_DUMPABLE` to 0 before reading, so no core dump carries it.
- **Without `encrypt_root`, stdin is untouched.** A plain compose never reads it, and `encrypt_root` with `--output` is refused before reading. A `--dry-run` writes nothing, so it reads no passphrase either.

## Key invariants

- The CLI is thin. Significant logic lives in libraries; the CLI orchestrates and presents.
- All operations have a `--dry-run` mode (operates on Plan, not Apply).
- All operations exit non-zero on failure with a clear stderr message.
- `--json` output is stable and documented.
- Every command runs under umask 022, whatever the caller's. Undeclared directories, the state store and a build's staging tree take the umask, so under the 077 of a careful shell a rebuild came out 700/600 where the dispatcher, which runs at 022, made 755/644, and diverged on modes alone; an install left `installed/<pkg>/` 0700 and every unprivileged `pkg list` after it failed.
- A permission failure reads `permission denied: <path>`, and an unprivileged caller gets a `hint:` line with the command to rerun under sudo (not under `--json`).
- Presentation flags reshape output and nothing else. `--collapse` and `-v`/`-vv`/`-vvv` change no behaviour, no exit code and no counted quantity, and neither touches `--json`.

## Test requirements

- **Snapshot tests** per subcommand (`insta` or `trycmd`): given fixture state, command output is byte-stable.
- **Integration:** smoke test of every subcommand against a Fedora VM.
- **JSON output:** parses as valid JSON; documented schema.

## Acceptance criteria for MVP

- [ ] `install` / `remove` / `upgrade` / `search` / `query` work end-to-end.
- [ ] `compose slice` works.
- [ ] `bundle create` produces a `.pkgtar`; `bundle install` installs one onto the system, recorded so `remove` and `autoremove` see it.
- [ ] `history` / `rollback` / `pin` per `docs/design/history.md`: a rollback converges exactly, survives the next `upgrade` through its pins, and `--transient` does not.
- [ ] `offline` round-trips: an air-gapped system's pins become a delta bundle that converges it.
- [ ] All subcommands have snapshot tests.
- [ ] Coverage >=85% (presentation logic; most coverage lives in libraries).
