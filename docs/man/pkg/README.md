# `pkg` manual pages

Unix manual pages for the `pkg` client. Each page is authored in markdown
(`<page>.md`) and rendered to roff with mandown; the rendered roff is committed
beside it, so nothing that builds or packages them needs mandown. They are
written by hand against the `pkg-cli` crate; the CLI definition in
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
| [`pkg.1`](pkg.1.md) | Index, global options, spec grammar, files, exit status |
| [`pkg-install.1`](pkg-install.1.md) | `install` / `add` |
| [`pkg-remove.1`](pkg-remove.1.md) | `remove` / `delete` / `uninstall` / `erase` |
| [`pkg-autoremove.1`](pkg-autoremove.1.md) | `autoremove` |
| [`pkg-upgrade.1`](pkg-upgrade.1.md) | `upgrade` / `update` |
| [`pkg-check-update.1`](pkg-check-update.1.md) | `check-update` / `check-updates` |
| [`pkg-stage-update.1`](pkg-stage-update.1.md) | `stage-update` |
| [`pkg-search.1`](pkg-search.1.md) | `search` / `find` |
| [`pkg-list.1`](pkg-list.1.md) | `list` |
| [`pkg-list-sets.1`](pkg-list-sets.1.md) | `list-sets` |
| [`pkg-query.1`](pkg-query.1.md) | `query` / `show` |
| [`pkg-verify.1`](pkg-verify.1.md) | `verify` / `check` |
| [`pkg-repair.1`](pkg-repair.1.md) | `repair` |
| [`pkg-info.1`](pkg-info.1.md) | `info` |
| [`pkg-license.1`](pkg-license.1.md) | `license` |
| [`pkg-sbom.1`](pkg-sbom.1.md) | `sbom` |
| [`pkg-set.1`](pkg-set.1.md) | `set list`, `set show` |
| [`pkg-repo.1`](pkg-repo.1.md) | `repo list/add/remove/enable/disable` |
| [`pkg-compose.1`](pkg-compose.1.md) | `compose root/slice/oci/image` |
| [`pkg-bundle.1`](pkg-bundle.1.md) | `bundle create`, `bundle install` |
| [`pkg-offline.1`](pkg-offline.1.md) | `offline export-pins`, `offline bundle-create`, `offline upgrade` |
| [`pkg-sign.1`](pkg-sign.1.md) | `sign` |
| [`pkg-verify-sig.1`](pkg-verify-sig.1.md) | `verify-sig` |
| [`pkg-provenance.1`](pkg-provenance.1.md) | `provenance verify/rebuild/download-sources` |
| [`pkg-build.1`](pkg-build.1.md) | `build` |
| [`pkg-keygen.1`](pkg-keygen.1.md) | `keygen` |
| [`pkg-triggers.1`](pkg-triggers.1.md) | `triggers run`, `triggers list` |
| [`pkg-history.1`](pkg-history.1.md) | `history`, `history info`, `history export` |
| [`pkg-rollback.1`](pkg-rollback.1.md) | `rollback` |
| [`pkg-pin.1`](pkg-pin.1.md) | `pin`, `unpin` |
| [`pkg-completion.1`](pkg-completion.1.md) | `completion` |

### Section 5 -- file formats and locations

| Page | Covers |
|---|---|
| [`pkg.toml.5`](pkg.toml.5.md) | `/etc/pkg.toml` -- `confirm`, `[install] include_subpkgs`, `[license]`, `[history]` |
| [`pkg-repos.d.5`](pkg-repos.d.5.md) | `/etc/pkg/repos.d/*.toml` and `/etc/pkg/*.root.json` |
| [`pkg-pins.d.5`](pkg-pins.d.5.md) | `/etc/pkg/pins.d/*.toml` -- local pins above every repo |
| [`pkg-state.5`](pkg-state.5.md) | `/var/lib/pkg/` -- installed set, staging, index, roots, history, lock |

### Section 7 -- concepts

| Page | Covers |
|---|---|
| [`pkg-chain.7`](pkg-chain.7.md) | Repo precedence, position-decides, pins, convergence |
| [`pkg-sets.7`](pkg-sets.7.md) | Sets and selection roots |
| [`pkg-subpkgs.7`](pkg-subpkgs.7.md) | Subpackage classes and bare-name expansion |
| [`pkg-repository-layout.7`](pkg-repository-layout.7.md) | Repository tree and metadata layout |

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

After editing a page's markdown:

```
make man          # regenerate the roff from every <page>.md
make man-check    # fail if a committed page is stale
make man-read     # read them all
```

## Installing

```
install -Dm0644 -t "$DESTDIR/usr/share/man/man1" *.1
install -Dm0644 -t "$DESTDIR/usr/share/man/man5" *.5
install -Dm0644 -t "$DESTDIR/usr/share/man/man7" *.7
```

The `mandb` trigger regenerates the index; see [`pkg-triggers.1`](pkg-triggers.1.md).

## Conventions

- ASCII source only, per the workspace rule. mandown emits every hyphen as
  `\-`, so text copied out of a rendered page pastes back into a shell
  unchanged.
- `# NAME`, `# SYNOPSIS`, ... as top-level headings; definition lists
  (`` `--flag` *ARG* `` then `:   body`) for options; indented blocks for
  examples. mandown emits no tables, and it flattens a definition list nested
  in another, so a nested list is a bullet list (`` - `term`: body ``).
- A code block line may not start with `.`: mandown passes it through as a
  roff request. Indent it by one space.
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
make man man-check
for f in *.1 *.5 *.7; do man --warnings -l "$f" >/dev/null; done
```
