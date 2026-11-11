# pkg-cli `--json` output schema

This document is the contract for the `--json` output of the `pkg` binary.
The schemas here are the ones tested against in `tests/e2e.rs` and
`tests/e2e_more.rs`; changes to these shapes are breaking changes and need
a STATUS bump and a CHANGES entry.

Per `docs/components/pkg-cli.md`, the CLI is the thin presentation layer.
The shapes below are derived directly from the library types in pkg-format,
pkg-resolve, pkg-install, and pkg-sign; renames/additions in those crates
ripple through here.

## Conventions

- All success responses have `"ok": true`. All error responses have
  `"ok": false` and an `"error": "<message>"` field, emitted to stderr.
- Successful output goes to stdout, errors to stderr.
- Object key order is not guaranteed and must not be relied on.
- Unknown additional keys may appear in future versions; consumers must
  ignore them rather than reject the response.
- Numeric sizes are byte counts as JSON numbers (u64-range).
- `--collapse` is a human-presentation flag everywhere it applies -- the
  listing, the transaction plan, the compose closure, search hits -- and
  never changes a JSON shape. JSON is always the flat per-subpkg list.

## Error envelope

Any subcommand, on failure, emits to stderr (and exits non-zero):

```
{ "ok": false, "error": "<human-readable message>", "version": "<pkg version>" }
```

`version` is the build that failed, as `pkg --version` prints it. Without
`--json` the same failure ends with a `version: pkg-<version>` line, and so
does a panic.

A command line that does not parse gets the same envelope, with the
argument parser's message and exit code 2, when `--json` appears before
any `--`. `--help` and `--version` still print their text.

## `pkg search <query> [--provides] [--requires] [--conflicts] [--file] [--installed]`

```
{
  "ok": true,
  "query": "<query string>",
  "hits": [
    {
      "name": "<pkg>",
      "subpkg": "<sub>",
      "version": "<ver>",
      "matched": [
        { "rel": "provides" | "requires" | "conflicts",
          "capability": "<namespace>:<name>" },
        ...
      ]
    },
    ...
  ],
  "file_hits": [
    {
      "source":  "installed" | "<repo>" | "-",
      "name":    "<pkg>",
      "subpkg":  "<sub>",
      "version": "<ver>",
      "release": <u32>,
      "path":    "<absolute path>"
    },
    ...
  ]
}
```

`hits` is sorted and deduplicated. Empty array on no matches. Name/subpkg
matches are always considered; each `--provides` / `--requires` / `--conflicts`
flag additionally matches the query (case-insensitive substring) against that
relation's capabilities in their `namespace:name` form (e.g. `soname:libc.so.6`,
`pkgconfig:glib-2.0`). `matched` lists the capabilities that hit and is empty
for a name-only match.

`file_hits` is the `--file` dimension: packages shipping a path the query
names, one row per (source, package, path). It is `[]` unless `--file` was
given. `source` is `installed` for a hit in pkg-state, else the repo that
answers for the name (`-` when no configured repo pins it); a package both
installed and published yields two rows, installed first. An unreadable
pkg-state warns on stderr and drops the installed rows rather than failing the
query.

`--installed` scopes the whole answer to pkg-state: `hits` and `file_hits`
both carry installed packages only, every `source` is `installed`, and the
repo chain is not consulted at all. The document shape is unchanged. Since
there is no second source to degrade to, an unreadable pkg-state fails the
command here rather than warning -- reporting an empty answer for a query
that never ran would be worse than an error. A *missing* state root is not
that case: it means nothing is installed, and answers with empty arrays.

Path matching is case-sensitive, and the slash picks the subject: a query
containing `/` matches the whole path, one without it matches the file name
alone. `*` (any run of characters, including `/`) and `?` (exactly one) glob
whichever subject that chose -- so `/usr/bin/gzip` is an exact path, `gzip` an
exact file name, `*.so.6` a file name at any depth, and `/usr/lib64/*` a
directory's contents. No character classes, no brace expansion.

## `pkg query <name> [--files] [--provides] [--requires] [--conflicts]`

```
{
  "ok": true,
  "hits": [
    {
      "name":    "<pkg>",
      "subpkg":  "<sub>",
      "variant": null | "<ver>-<rel>",
      "version": "<ver>",
      "release": <u32>,
      "arch":    "<arch>",
      "provides":  ["<namespace>:<name>", ...],
      "requires":  ["<namespace>:<name>", ...],
      "conflicts": ["<namespace>:<name>", ...],
      "files": [
        { "type": "file", "path": "<abs>", "mode": "0755",
          "size": <u64>, "sha256": "<hex>" },
        { "type": "symlink", "path": "<abs>", "target": "<target>" },
        { "type": "dir", "path": "<abs>", "mode": "0755" },
        ...
      ]
    },
    ...
  ]
}
```

A miss exits non-zero with the error envelope. `variant` is non-null only
for multi-installable packages. `provides`/`requires`/`conflicts`/`files` keys
are present only when their flag is passed; `mode` is 4-digit octal.

## `pkg list [--all] [--collapse=roots|sets|main|none]`

```
{
  "ok": true,
  "source": "installed" | "repo",
  "packages": [
    {
      "name":    "<pkg>",
      "subpkg":  "<sub>",
      "variant": null | "<ver>-<rel>",
      "version": "<ver>",
      "release": <u32>,
      "arch":    "<arch>",
      "repo":    null | "<repo-name>"
    },
    ...
  ]
}
```

`source` is `"installed"` (from pkg-state) by default, `"repo"` with `--all`
(every package the configured repo chain makes current). `repo` is the chain
repo that answers for the name, or `null` when no configured repo carries it.
`packages` is always the flat, per-subpkg list sorted by (name, subpkg,
version, release); `--collapse` is a human-presentation flag and does not change
the JSON shape. `variant` is non-null only for multi-installable packages. An
empty set is `"packages": []`, exit 0.

Root attribution rides along at every collapse level: it attributes rather than
removes -- no row ever leaves the JSON -- so its presence must not depend on a
human-presentation flag. Each package gains two arrays, and the roots ride
alongside:

- `"covered_by"`: every set root whose *membership* names the row, in root
  order (`[]` when none does). Bare set names, sets only -- this is the
  `--collapse=sets` question.
- `"pulled_by"`: every root whose *dependency closure* reaches the row, in
  root order (`[]` when none does). Sigil-qualified -- `+xorg` for a set,
  `htop` for a package -- because set and package names share one namespace
  and a bare label could not say which was meant. A row a root names is also
  a row it reaches, so `covered_by` implies `pulled_by` whenever the closure
  was walked at all.

```
  "sets": [
    {
      "name":            "<set>",
      "repos":           ["<repo-name>", ...],
      "members_present": <usize>,
      "members_total":   <usize>,
      "deps_pulled":     null | <usize>,
      "unresolved":      null | "<why>"
    },
    ...
  ],
  "package_roots": [
    { "name": "<pkg>", "installed": true | false, "deps_pulled": null | <usize> },
    ...
  ]
```

`repos` is every repo contributing members (sets union across the chain rather
than shadowing). `members_present` counts the set's members the listing holds
-- installed, or offered by the chain under `--all` -- out of `members_total`,
its flattened membership. This is the same fraction `pkg list-sets` prints for
that set. `deps_pulled` counts the distinct package names the root's closure
reached that its membership never named -- what it pulled in, denominated in
names like the members are. A member or a dependency two roots both account
for is counted by both, so neither number sums to the rows a collapsed human
listing hides. `unresolved` is a sentence when the set does not expand --
including a recorded root the chain no longer defines, which is reported, never
dropped -- and the set then covers nothing.

`deps_pulled` is `null`, and `pulled_by` empty, when no closure was walked: a
`--all` listing, where reachability is not a question about the rows being
listed. `installed` is false for a package root whose package is no longer
there -- recorded intent outliving its installation, reported rather than
dropped.

`covered_by`, `pulled_by`, `sets` and `package_roots` are absent only when the
chain's set metadata could not be read at all, which also warns on stderr: a
listing must list, so an unreachable chain costs the overlay rather than the
packages.

## `pkg info <manifest-path>`

```
{
  "ok": true,
  "name":    "<pkg>",
  "subpkg":  "<sub>",
  "version": "<ver>",
  "release": <u32>,
  "arch":    "<arch>",
  "payload": {
    "algorithm": "tar.zst",
    "sha256":    "<hex-64>",
    "size":      <u64>
  },
  "license":    "<SPDX expression>",
  "file_count": <usize>
}
```

## `pkg license [SPEC] [--text] [--files] [--unknown] [--mismatch] [--check] [--match GLOB] [--all]`

```
{
  "ok": true,
  "subject": "installed" | "repo",
  "packages": [
    {
      "name":    "<pkg>",
      "subpkg":  "<sub>",
      "variant": null | "<ver>-<rel>",
      "version": "<ver>",
      "release": <u32>,
      "arch":    "<arch>",
      "declared":     "<SPDX expression>",
      "ids":          ["<SPDX id>", ...],
      "required":     ["<SPDX id>", ...],
      "unidentified": <bool>,
      "text": [
        { "path": "<abs>", "spdx": "<SPDX id>", "content": "<text>" | null },
        ...
      ],
      "blocked":    ["<SPDX term>", ...],
      "undeclared": [ { "spdx": "<SPDX id>", "path": "<abs>" }, ... ]
    },
    ...
  ]
}
```

`subject` says which set answered: the installed state, or the repo chain
(under `--all`, or when a named package is not installed).

`declared` is the package-level expression verbatim -- the recipe's
`license_hint`. `ids` is its decomposition and `required` the subset no choice
through the expression can avoid, so a consumer never has to parse SPDX to ask
"is there any GPL here" or "am I actually bound by it". For
`Apache-2.0 OR MIT`, `ids` holds both and `required` is empty.

`text` is the per-file evidence from `[license] files`, each entry carrying the
id matched for *that file*, which may disagree with `declared`. It is `[]`
rather than an absent key when the package ships no license text at all: the
absence is the finding. `content` appears only under `--text`, and is `null`
for a file that could not be read.

`unidentified` is true when the expression uses the SPDX `LicenseRef-` /
`DocumentRef-` escape hatch, or does not parse.

`blocked` appears only under `--check`: the terms `[license]` refuses that this
expression names. It can be empty on a reported package -- that is the
`unknown = "deny"` case, where nothing named was refused but the expression
cannot be identified. `undeclared` appears only under `--mismatch`.

`--unknown`, `--mismatch` and `--check` filter `packages` and change nothing
else; `--match` filters it further. `--check` reports a violation through the
**exit code** (1), not through `ok`: a found violation is a successful report,
as with `pkg check-update`.

### `pkg license --summary`

A different question, so a different document:

```
{
  "ok": true,
  "subject": "installed" | "repo",
  "licenses": [
    { "id": "<SPDX id>", "packages": <usize>, "optional": <usize> },
    ...
  ],
  "totals": {
    "packages":     <usize>,
    "ids":          <usize>,
    "unidentified": <usize>,
    "without_text": <usize>
  }
}
```

`optional` is how many of those packages are merely *offered* that license --
it appears only on a branch of an `OR` they could decline. `licenses` is
ordered by id; the human listing orders by count. Counts are per collapsed
row, so they follow `--collapse`, unlike `packages` above.

## `pkg sbom [--format spdx|cyclonedx] [--output PATH] [--name NAME] [--sign-key FILE] [--provenance]`

The one command whose stdout is **not** a pkg envelope. It emits the SBOM
document itself -- SPDX 2.3 JSON or CycloneDX 1.6 JSON -- because the point is
to hand it to tooling that speaks those formats. `--json` therefore changes
nothing about the document; it only silences the paths written to stdout when
`--output` is used. A failure is still the ordinary error envelope on stderr.

The schemas are the formats' own. What the projection guarantees:

- `name` / component `name` is `<pkg>/<subpkg>`; the PURL is
  `pkg:rpm/ur/<name>@<ver>-<rel>?arch=<arch>&subpkg=<subpkg>`, so a scanner
  matching `name@version` matches without knowing about subpackages.
- The checksum is the payload blob's SHA-256 -- the artifact hash, not a hash
  of the file list.
- The licence is the declared expression verbatim. SPDX `licenseConcluded` is
  always `NOASSERTION`: concluding is a review this tool has not performed.
- Every `LicenseRef-` is declared in `hasExtractedLicensingInfos` with
  `extractedText: NOASSERTION`, because a document referencing a ref it never
  defines is not valid SPDX.
- Dependency edges come from the installed capability graph (SPDX
  `DEPENDS_ON`, CycloneDX `dependencies`).
- The document identifier is derived from a content hash of the component set,
  never a random UUID, and `created` comes from `SOURCE_DATE_EPOCH` when it is
  set. The same set renders the same bytes.
- The SBOM version is the newest committed transaction's sequence number:
  CycloneDX `version`, SPDX subject `versionInfo`. It is outside the
  identifier.
- `--sign-key` writes `<document>.sig` beside each document and prints its
  path with the others.
- `--provenance` adds each component's builder and a pointer to its signed
  provenance record; a component whose record does not verify has neither.

`pkg sbom --verify DOC --trust-key HEX` is an ordinary command: with `--json`
it prints `{"ok": true, "document", "signature", "public_key"}`; a failure is
the error envelope.

`pkg compose --sbom <formats>` writes the same document beside the artifact as
`<artifact>.spdx.json` / `<artifact>.cdx.json`, with the composed closure as
the component list and the timestamp pinned (an unset `SOURCE_DATE_EPOCH`
means the epoch, not the clock).

`pkg compose --licenses` writes `<artifact>.licenses.json` beside it:

```
{
  "schema": 1,
  "subject": "fhs" | "slice" | "oci" | "image",
  "name": "<artifact file name>",
  "packages": [ ... ],
  "licenses": [ { "id": "<SPDX id>", "packages": <usize> }, ... ],
  "totals": { "packages": <usize>, "ids": <usize>,
              "unidentified": <usize>, "without_text": <usize> }
}
```

Each `packages` entry has the same shape as `pkg license --json` above
(without `blocked` / `undeclared`), so one parser reads both. Licence text is
not carried: it is inside the artifact, at the paths under `text`.

## `pkg list-sets` (and `pkg set list`, its `--all` spelling)

```
{
  "ok": true,
  "source": "installed" | "chain",
  "sets": [
    {
      "name":              "<set>",
      "description":       null | "<text>",
      "installed":         true | false | null,
      "member_count":      <usize>,
      "members_total":     <usize>,
      "members_installed": null | <usize>,
      "unresolved":        null | "<reason>"
    },
    ...
  ]
}
```

`source` is `installed` for the default (the sets recorded as selection roots)
and `chain` for `--all` (those roots unioned with every set the repo chain
publishes), sorted by name. `description` is the highest-precedence repo's
value; `member_count` is the number of direct members before nested `+ref`
expansion, `members_total` the size of the flattened closure, and
`members_installed` how many of those names pkg-state has installed.

`installed` says whether the set is a selection root. It and
`members_installed` are `null` when the installed state could not be read --
under `--all` an unreadable state degrades to unknown (with a warning on
stderr) rather than failing the query; the default listing, which *is* a state
query, errors instead.

`unresolved` is non-null when the set does not expand: a selection root the
chain no longer defines, a cycle, or a dangling nested ref. `members_total` and
`members_installed` are then 0 and `null`. A root that vanished from the chain
is still listed -- never silently dropped. An empty result is `"sets": []`,
exit 0.

## `pkg set show +<name>`

```
{
  "ok": true,
  "set": "<name>",
  "description": null | "<text>",
  "defined_in": [ "<repo>", ... ],
  "members": [
    { "member": "<pkg>",    "kind": "package", "from": ["<repo>", ...], "resolves_to": <resolution> },
    { "member": "+<child>", "kind": "set",     "from": ["<repo>", ...] },
    { "member": "<raw>",    "error": "<msg>" }
  ],
  "expanded":   [ "<pkg>", ... ],
  "unresolved": null | "<error>"
}
```

`set` is the bare name (the `+` sigil is stripped). `defined_in` is every chain
repo that contributes the set. `members` is the direct (un-expanded) member
list in union order; each carries `from` (the repos that listed it) and, for a
package, a `resolves_to`:

```
{ "state": "pinned",   "repo": "<repo>", "version": "<ver>", "release": <u32> }
{ "state": "unpinned", "repo": "<repo>" }
{ "state": "held" }                                # no repo in the chain pins it
```

`expanded` is the flat package-name closure with nested `+refs` resolved (`[]`
when the set does not fully expand); `unresolved` is the expansion error
(a cycle or dangling nested ref) or `null`. An unknown set is an error
envelope, exit non-zero.

## `pkg repo list [--all]`

```
{
  "ok": true,
  "kind": "repo-list",
  "repos_dir": "<dir>",
  "repos": [
    {
      "name":        "<repo>",
      "priority":    <i64>,
      "enabled":     true | false,
      "url":         null | "<base url>",
      "path":        null | "<local repo root>",
      "tuf_root":    null | "<anchor path>",
      "consumes":    [ "<repo>", ... ],
      "config_path": "<drop-in path>"
    },
    ...
  ]
}
```

Highest precedence first, ordered as `repos.d` describes it. Exactly one of
`url` / `path` is non-null. Disabled repos appear only under `--all`, appended
after the ordered ones (a disabled repo has no chain position). An empty
`repos.d` is `"repos": []`, exit 0. This order is the *configured* one; the
runtime chain can differ, because a repo's own attested `consumes` edge
outranks the config's.

## `pkg repo add <base-url>`

```
{
  "ok": true,
  "kind": "repo-add",
  "name":              "<repo>",
  "url":               "<base url>",
  "priority":          <i64>,
  "enabled":           true | false,
  "consumes":          [ "<repo>", ... ],
  "attested_consumes": [ "<repo>", ... ],
  "config_path":       "<drop-in path>",
  "tuf_root":          "<anchor path>",
  "fingerprint":       "<sha256 of 1.root.json>",
  "authenticated":     true | false,
  "packages":          <count>,
  "pins":              true | false,
  "sets":              true | false,
  "written":           true | false
}
```

`fingerprint` is the sha256 of the anchor bytes as served. `authenticated` is
whether a matching `--fingerprint` was supplied out-of-band -- under `--json`
it is always `true`, because `--json` cannot prompt and the unauthenticated
path therefore refuses with an error envelope rather than pinning. `consumes`
is what was written; `attested_consumes` is what the repo claimed, before
filtering to repos configured on this machine. `written` is `false` under
`--dry-run`. A fingerprint mismatch, an unreachable URL, and an anchor that
does not verify the repo's own metadata chain are all error envelopes that
write nothing.

## `pkg repo remove <name>`

```
{
  "ok": true,
  "kind": "repo-remove",
  "name":           "<repo>",
  "config_path":    "<drop-in path>",
  "anchor_removed": null | "<anchor path>",
  "dependents":     [ "<repo>", ... ]
}
```

`anchor_removed` is null when `--keep-anchor` was passed, when the repo named
no anchor, or when another configured repo points at the same one.
`dependents` is the repos that still `consumes` this one -- non-empty only
under `--force`, since otherwise the removal refuses.

## `pkg repo enable <name>` / `pkg repo disable <name>`

```
{
  "ok": true,
  "kind": "repo-toggle",
  "name":        "<repo>",
  "enabled":     true | false,
  "config_path": "<drop-in path>",
  "changed":     true | false
}
```

`enabled` is the state after the call, so it is `true` for `enable` and
`false` for `disable` whether or not anything moved. `changed` is `false` when
the repo was already in that state -- a no-op, exit 0, not an error. A flip
that would leave a chain no later command accepts (a dangling edge, a cycle,
two enabled repos of one name) is an error envelope that writes nothing,
unless `--force` was passed.

## `pkg install` / `pkg remove` / `pkg upgrade` (plan output)

Always emitted when the engine produced a plan, whether or not `--dry-run`
was passed:

```
{
  "ok": true,
  "kind": "plan",
  "install": [ {"name": ..., "subpkg": ..., "version": ...}, ... ],
  "remove":  [ {"name": ..., "subpkg": ..., "version": ...}, ... ],
  "upgrade": [
    {
      "from": {"name": ..., "subpkg": ..., "version": ...},
      "to":   {"name": ..., "subpkg": ..., "version": ...}
    },
    ...
  ],
  "fetches": [
    { "sha256": "<hex-64>", "size": <u64> },
    ...
  ],
  "estimated_disk_bytes": <u64>
}
```

If `--dry-run` is not set and `apply` succeeds, a second JSON object is
written to stdout:

```
{
  "ok": true,
  "kind": "tx-result",
  "seq":             <u64> | null,
  "installed_count": <usize>,
  "removed_count":   <usize>
}
```

`seq` is the transaction's number in `pkg history` and `/var/log/pkg.log`;
`null` when the transaction changed nothing and so took none.

Note: stdout therefore contains two JSON documents back-to-back when an
apply runs. Consumers should use a streaming parser or split on top-level
braces. (Open question: pin to a single envelope. Tracked in STATUS notes.)

`pkg upgrade` adds three fields to its plan document:

```
{
  ...the plan fields above...,
  "orphaned":        [ "<name>/<subpkg>", ... ],
  "held_roots":      [ "<root>", ... ],
  "needs_newer_pkg": [ { "id": "<name>/<subpkg>", "schema": 2 }, ... ]
}
```

`orphaned` lists installed subpackages held because no repo in the chain
pins their name, or because the repo that does left one of that name's
manifests out of its index. `held_roots` lists selection roots the chain
cannot expand. `needs_newer_pkg` lists installed subpackages held because
the repo answering for their name publishes some of it in a manifest schema
newer than this pkg reads (`schema`); every installed subpackage of such a
name is listed, readable or not, since the name is held whole. All three are
held, never removed, and all are empty lists when there are none.

The plan document also carries the installed names a local pin
(`/etc/pkg/pins.d`) holds away from what the chain names:

```
  "held_by_pin": [
    { "name": "openssl", "pinned": "3.5.1-2", "chain": "3.5.2-1" | null,
      "repo": "Base" | null, "file": "/etc/pkg/pins.d/rollback-50.toml" }
  ]
```

`pkg check-update --json` carries the same list under the same key.

### `pkg rollback [--to N] [--transient]`

The plan and `tx-result` documents of `pkg upgrade`. The plan gains:

```
{
  ...the plan fields above...,
  "rollback_to": <u64>,
  "pin":         [ "<name>", ... ],
  "unpin_files": [ "<path>", ... ]
}
```

`pin` names what the rollback pins in `rollback-<seq>.toml` (empty under
`--transient`); `unpin_files` are the pins files of earlier rollbacks it
undoes, removed once it commits.

### `pkg upgrade --to <FILE>`

The same two documents, with fields added and none changed, so a consumer of
the plain `upgrade` shapes reads these unchanged. The plan document gains:

```
{
  ...the plan fields above...,
  "target": {
    "file":        "<path as given>",
    "format":      "pins" | "image",
    "entries":     <usize>,
    "composition": "<name>" | null,
    "build_id":    "<ulid>" | null
  },
  "from_history": [ {"name": ..., "subpkg": ..., "version": ..., "release": ..., "digest": ...}, ... ],
  "untouched":    <usize>
}
```

`composition` and `build_id` are what an `image.json` states; a pins file
names neither. `from_history` lists the entries only superseded history
served (empty when the file equals the repos' current state). `untouched`
counts the installed `name/subpkg` the file does not name, which the plan
leaves alone. Under `--force`, a requirement of one of those that the plan
leaves unsatisfied is listed in `relaxed` with everything else force gave up.

After a committed transaction, the `tx-result` document gains:

```
{
  ...the tx-result fields above...,
  "target":      { ...as in the plan... },
  "converged":   <usize>,
  "roots_added": [ "<name>/<subpkg>", ... ]
}
```

`converged` is the number of entries the installed state was checked against
after the commit, all of them at their digest; a mismatch is an error envelope
instead. `roots_added` names the entries installed fresh and recorded as
selection roots.

A refusal (an entry no configured repo serves, a package outside the file the
plan would change or break, a file that is neither a pins file nor an
`image.json`) is the error envelope, exit 1, and nothing is applied. A plan
with nothing to do is a plan document with empty lists, exit 0.

## `pkg history [--package NAME] [-n N]`

```
{
  "ok": true,
  "kind": "history",
  "records": [ <record>, ... ],
  "breaks": [ <u64>, ... ],
  "drift_since": <u64> | null
}
```

`records` are newest first, each the history record as pkg-state stores it
(`docs/design/history.md`, "Contents"): `seq`, `time`, `kind`, `command`,
`user`, `sudo_user`, `state_before`, `state_after`, `change` (each
`action` `install` | `remove` | `replace`, `name`, `subpkg`, `from` / `to`
with `version`, `release`, `arch`, `sha256`, `variant`), `roots`, and for
a rollback `rollback_to`, `pins_file`, `pinned`. Absent optional fields are
omitted. `breaks` are records whose `state_before` does not follow the
previous record; `drift_since` names the newest record when the live
installed set is not what it left.

`pkg history info N`: `{"ok": true, "kind": "history-record", "record":
<record>, "snapshot_retained": <bool>, "break_before": <bool>}`.

`pkg history export N`: `{"ok": true, "kind": "history-export", "seq": N,
"path": "<file>", "subpkgs": <usize>}`.

## `pkg pin [NAME]...` / `pkg unpin NAME... | --all`

With names: `{"ok": true, "kind": "pinned" | "unpinned", "names": [...],
"path": "<file or dir>"}`. `pkg pin` alone:

```
{
  "ok": true,
  "kind": "pins",
  "pins": [ { "name": "...", "pinned": "<v>-<r>", "file": "<path>",
              "origin": "..." | null, "chain": "<comparison>" } ]
}
```

## `pkg stage-update [NAMES]... [--dry-run] [--provisional] [--verify]`

```
{
  "ok": true,
  "dry_run": <bool>,
  "blobs_total": <usize>,
  "blobs": <usize>,
  "bytes": <u64>
}
```

`blobs_total` is how many payloads the upgrade plan needs; `blobs` and
`bytes` are how many of them this run fetched, or under `--dry-run` would
fetch.

### `pkg stage-update --prune [--dry-run]`

```
{ "ok": true, "dry_run": <bool>, "pruned": <usize>, "bytes_freed": <u64> }
```

Under `--dry-run` the counts are what would be deleted, and nothing is.

## `pkg triggers list`

```
{
  "ok": true,
  "kind": "triggers-list",
  "rules": [ { "name": "<rule>", "watch": [ "<glob>", ... ], "command": "<command line>" }, ... ]
}
```

## `pkg triggers run [--changed <PATH>]...`

```
{
  "ok": <bool>,
  "kind": "triggers-run",
  "ran": <usize>,
  "failed": <usize>,
  "skipped": <usize>,
  "results": [ { "rule": "<rule>", "status": "<status>", "ok": <bool>, "ms": <u128> }, ... ]
}
```

`ok` is false when any rule failed, and the command exits 1. A skipped rule
(its tool is not installed) is not a failure.

## `pkg autoremove`

The converge orphan sweep, `remove = installed - closure(roots)`. Its output
reuses the plan / tx-result shapes above:

- With orphans to remove: the same `{"kind": "plan"}` (a remove-only plan),
  then -- if not `--dry-run` and `apply` succeeds -- the `{"kind":
  "tx-result"}` object (two documents back-to-back, as for remove).
- No orphans: a single terminal envelope

  ```
  { "ok": true, "kind": "autoremove", "removed": [] }
  ```

An unresolvable set root **holds** the converge: an error envelope, exit
non-zero, nothing removed. With no selection roots recorded at all (a system
predating root tracking), nothing is removed either -- `--json` emits the empty
`{"kind": "autoremove", "removed": []}` form, exit 0.

## `pkg compose {slice,oci,image}`

Plan output before composition runs (always emitted under `--json`):

```
{
  "ok": true,
  "kind": "compose-plan",
  "output": "<path>",
  "install": [ {"name": ..., "subpkg": ..., "version": ...,
                "release": <u32>, "digest": "<payload sha256>"}, ... ]
}
```

`--dry-run` stops here. Without it the compose runs; failure is the error
envelope. Success is exit 0 with the artifact (and any `--sbom` /
`--licenses` sidecars beside it) written, and a second document after the
plan, the same shape with `"kind": "compose-result"`: the closure the
artifact was composed from, so a caller records what was installed rather
than resolving the descriptor a second time. `output` there is the artifact
(the device under `--target`). As for an apply, stdout then holds two
documents back-to-back.

## `pkg bundle create`

No structured success payload yet; status conveyed by exit code, with the
error envelope on failure. To be expanded once `compose-core` and `pkg-tar`
pin a shared bundle-result type.

## `pkg bundle install <bundle> [--spec <spec>]... [--full-closure]`

Installs onto this system, so it emits what the other installing commands
emit: the plan document, then the result document, exactly as documented under
`pkg install` / `pkg remove` / `pkg upgrade` above. `--dry-run` stops after the
plan.

## `pkg sign <manifest> --key <key>`

```
{
  "ok": true,
  "manifest":   "<path>",
  "public_key": "<hex-64>",
  "signature":  "<hex-128>"
}
```

The manifest at `<path>` is rewritten in canonical form with the new
`[signature]` table.

## `pkg verify-sig <manifest>`

```
{
  "ok": true,
  "manifest":   "<path>",
  "public_key": "<hex-64>",
  "valid":      true
}
```

A failed verification exits non-zero with the error envelope.

## `pkg keygen [--force]`

```
{
  "ok": true,
  "path":       "<$XDG_CONFIG_HOME/pkg/build.key>",
  "public_key": "<hex-64>"
}
```

An existing key without `--force` exits non-zero with the error envelope
and leaves the key untouched.

## `pkg build <recipe-dir> --out <dir>`

```
{
  "ok": true,
  "out":        "<dir>",
  "root_json":  "<dir>/metadata/1.root.json",
  "public_key": "<hex-64>",
  "packages": [
    {
      "name":           "<name>",
      "subpkg":         "<subpkg>",
      "version":        "<version>",
      "release":        <u32>,
      "arch":           "<arch>",
      "payload_sha256": "<hex-64>"
    }
  ]
}
```

One entry per published subpackage. The build log goes to stderr at every
verbosity, so stdout stays this one document.

## `pkg verify <name> [--root <dir>] [--quiet]`

```
{
  "ok": true | false,
  "checked": <count>,
  "failed": <count>,
  "packages": [
    { "package": "<name>/<sub>", "problems": ["FAIL  <code> <path>", ...] },
    ...
  ]
}
```

Each installed subpkg of `<name>` is walked and its files checked against the
on-disk copies under `--root` (default `/`). `problems` lists only the failing
files; a `<code>` is one of `missing`, `type`, `size`, `mode`, `sha256`,
`target`, `io`. `ok` is true iff `failed == 0`; when any file fails the process
also exits non-zero (the top-level error envelope is written to stderr, this
report to stdout). `--quiet` affects only human output. A name that is not
installed exits non-zero with the error envelope. On failure the error message
recommends `pkg repair <name>`.

## `pkg repair <name> [--root <dir>] [--dry-run]`

```
{
  "ok": true,
  "restored": <count>,
  "repaired": [
    { "package": "<name>/<sub>", "files": ["<abs path>", ...] },
    ...
  ]
}
```

Verifies each installed subpkg of `<name>` (same check as `pkg verify`); any
subpkg with a failing file has its whole payload re-laid under `--root` via the
verify-before-commit extractor, restoring every file to the manifest. `restored`
counts the files that had drifted; `repaired[].files` lists them per subpkg. A
package that verifies clean returns `{"ok": true, "restored": 0, "repaired": []}`.
`--dry-run` writes nothing and instead returns `"dry_run": true` with
`"would_restore": <count>`. A file still failing after re-lay (a read-only path)
exits non-zero with the error envelope; a not-installed name likewise.
