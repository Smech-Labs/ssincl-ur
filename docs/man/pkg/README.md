# `pkg` manual pages

Unix manual pages for the `pkg` client, in roff (`man(7)`) source. Written by
hand against the `pkg-cli` crate; the CLI definition in
[`pkg-cli/src/cli.rs`](../../../pkg-cli/src/cli.rs) and the output code under
`pkg-cli/src/cmd/` are the source of truth these pages describe.

Split follows git's convention: a top-level `pkg(1)` acting as index and
common-usage guide, one page per subcommand named `pkg-<subcommand>`, section 5
pages for the file formats, and section 7 pages for the concepts the commands
assume.

## Index

### Section 1 -- commands

| Page | Covers |
|---|---|
| [`pkg.1`](pkg.1) | Index, global options, spec grammar, files, exit status |
| [`pkg-install.1`](pkg-install.1) | `install` / `add` |
| [`pkg-remove.1`](pkg-remove.1) | `remove` / `delete` / `uninstall` / `erase` |
| [`pkg-autoremove.1`](pkg-autoremove.1) | `autoremove` |
| [`pkg-upgrade.1`](pkg-upgrade.1) | `upgrade` / `update` |
| [`pkg-check-update.1`](pkg-check-update.1) | `check-update` / `check-updates` |
| [`pkg-stage-update.1`](pkg-stage-update.1) | `stage-update` |
| [`pkg-search.1`](pkg-search.1) | `search` / `find` |
| [`pkg-list.1`](pkg-list.1) | `list` |
| [`pkg-list-sets.1`](pkg-list-sets.1) | `list-sets` |
| [`pkg-query.1`](pkg-query.1) | `query` / `show` |
| [`pkg-verify.1`](pkg-verify.1) | `verify` / `check` |
| [`pkg-repair.1`](pkg-repair.1) | `repair` |
| [`pkg-info.1`](pkg-info.1) | `info` |
| [`pkg-license.1`](pkg-license.1) | `license` |
| [`pkg-sbom.1`](pkg-sbom.1) | `sbom` |
| [`pkg-set.1`](pkg-set.1) | `set list`, `set show` |
| [`pkg-repo.1`](pkg-repo.1) | `repo list/add/remove/enable/disable` |
| [`pkg-compose.1`](pkg-compose.1) | `compose root/slice/oci/image` |
| [`pkg-bundle.1`](pkg-bundle.1) | `bundle create`, `bundle install` |
| [`pkg-offline.1`](pkg-offline.1) | `offline export-pins`, `offline bundle-create`, `offline upgrade` |
| [`pkg-sign.1`](pkg-sign.1) | `sign` |
| [`pkg-verify-sig.1`](pkg-verify-sig.1) | `verify-sig` |
| [`pkg-provenance.1`](pkg-provenance.1) | `provenance verify/rebuild/download-sources` |
| [`pkg-build.1`](pkg-build.1) | `build` |
| [`pkg-keygen.1`](pkg-keygen.1) | `keygen` |
| [`pkg-triggers.1`](pkg-triggers.1) | `triggers run`, `triggers list` |
| [`pkg-history.1`](pkg-history.1) | `history`, `history info`, `history export` |
| [`pkg-rollback.1`](pkg-rollback.1) | `rollback` |
| [`pkg-pin.1`](pkg-pin.1) | `pin`, `unpin` |
| [`pkg-completion.1`](pkg-completion.1) | `completion` |

### Section 5 -- file formats and locations

| Page | Covers |
|---|---|
| [`pkg.toml.5`](pkg.toml.5) | `/etc/pkg.toml` -- `confirm`, `[install] include_subpkgs`, `[license]`, `[history]` |
| [`pkg-repos.d.5`](pkg-repos.d.5) | `/etc/pkg/repos.d/*.toml` and `/etc/pkg/*.root.json` |
| [`pkg-pins.d.5`](pkg-pins.d.5) | `/etc/pkg/pins.d/*.toml` -- local pins above every repo |
| [`pkg-state.5`](pkg-state.5) | `/var/lib/pkg/` -- installed set, staging, index, roots, history, lock |

### Section 7 -- concepts

| Page | Covers |
|---|---|
| [`pkg-chain.7`](pkg-chain.7) | Repo precedence, position-decides, pins, convergence |
| [`pkg-sets.7`](pkg-sets.7) | Sets and selection roots |
| [`pkg-subpkgs.7`](pkg-subpkgs.7) | Subpackage classes and bare-name expansion |
| [`pkg-repository-layout.7`](pkg-repository-layout.7) | Repository tree and metadata layout |

## Reading them without installing

```
man ./pkg.1
man ./pkg-install.1
```

Or point `MANPATH` at a staged tree:

```
mkdir -p /tmp/man/man1 /tmp/man/man5 /tmp/man/man7
cp *.1 /tmp/man/man1/; cp *.5 /tmp/man/man5/; cp *.7 /tmp/man/man7/
MANPATH=/tmp/man man pkg
```

## Rendering

```
groff -man -Tutf8 pkg.1 | less -R      # terminal
groff -man -Tascii pkg.1 | col -bx     # plain text
groff -man -Tpdf pkg.1 > pkg.pdf       # pdf
```

## Installing

```
install -Dm0644 -t "$DESTDIR/usr/share/man/man1" *.1
install -Dm0644 -t "$DESTDIR/usr/share/man/man5" *.5
install -Dm0644 -t "$DESTDIR/usr/share/man/man7" *.7
```

The `mandb` trigger regenerates the index; see [`pkg-triggers.1`](pkg-triggers.1).

## Conventions

- ASCII source only, per the workspace rule. `\-` is used for every
  hyphen-minus that is part of a command, option or path, so text copied out of
  the rendered page pastes back into a shell unchanged. Plain `-` is used only
  for prose hyphenation.
- `.EX` / `.EE` for examples, `.TP` for option lists. No `.TQ`, no groff-only
  macros beyond `.EX`/`.EE`, so the pages render under both groff and mandoc.
- Every page carries an `EXAMPLES` section and a `SEE ALSO` that reaches both
  the sibling pages and the authoritative design docs under `docs/design/`.

## Keeping them true

These pages document observable behaviour: flags, output shapes, exit status,
file locations. When any of those change in `pkg-cli`, the page changes with
them. In particular:

- flags and help text: `pkg-cli/src/cli.rs`
- human output: `pkg-cli/src/cmd/*.rs`
- JSON schemas: [`pkg-cli/JSON.md`](../../../pkg-cli/JSON.md)
- verbosity contract: [`pkg-cli/VERBOSITY.md`](../../../pkg-cli/VERBOSITY.md)
- state layout: `pkg-state/src/`
- repository layout: `repo-layout/src/lib.rs`

Verify a change renders cleanly before committing:

```
for f in *.1 *.5 *.7; do groff -man -Tutf8 -ww "$f" >/dev/null; done
```
