# Manifest schema register

The register of what each manifest schema adds, and of the client changes that
are *not* schema changes and need a different gate. The contract this register
serves -- line 1, derivation, the stop rule, retirement -- is
[`manifest-schema.md`](manifest-schema.md). `pkg_format::schema::derive` is the
code side of this register: a row here and a rule there land in the same
commit, and neither exists without the other.

## Which changes are schema changes

A change to what pkg does with a package falls into exactly one of three
kinds. Deciding which comes first, because each has its own gate.

**A. Manifest format.** A new key, table or value shape that a `pkg-meta`
carries. An older pkg cannot parse it. This is a schema feature: it gets a row
below, it is derived from content, and an older client stops on it
(`SchemaTooNew`) rather than misreading it.

**B. Client interpretation.** The manifest bytes are unchanged, but what pkg
does with them changes: which subpkgs a bare name expands to, which trigger a
dropped file fires, how a require is matched. An older client reads the same
manifests and quietly does the old thing. Derivation cannot see this -- there
is no new byte to derive from -- so it is **not** a schema feature. Its gates
are listed under "Client rules" below.

**C. Producer only.** Classify rules deciding which files land in which subpkg,
autodep, build flags, recipe tables. The manifests change content but not
shape, and any pkg that reads the schema reads them correctly. No gate, unless
the change only works with a client that interprets it differently -- then it
is a B change as well, and gated as one.

The test for A versus B: *does an older pkg, given the new manifest, fail to
parse it?* If yes, A. If it parses and does something wrong, B. A B change can
be turned into an A change by moving the rule into the manifest as data (see
"Making a client rule manifest data"), which is how a B change becomes
something an older client refuses instead of gets wrong.

## Entry format

Every schema feature row carries these fields. A row is written when the
feature is designed, with status `planned`, and completed when it lands.

- **schema** -- the schema the feature first appears in. Features are added in
  schema order; a schema can hold several.
- **name** -- a stable kebab-case identifier, used for the rule in
  `schema::derive` and in tests.
- **status** -- `planned`, `landed` (with the pkg version and commit that
  shipped it), or `retired` (with the schema floor that retired it).
- **manifest surface** -- the exact keys, their value grammar, and the
  canonical form: key order, quoting, and where in the manifest they sit.
- **used when** -- the predicate `derive` tests. It is true only when the
  feature changes the bytes, never when the build merely knows the feature.
- **empty form** -- what a manifest that does not use the feature looks like.
  It must be byte-identical to the previous schema's writer output, so
  rebuilds reproduce across the bump.
- **producer** -- what emits it (autobuilder, pkg-build, a recipe table) and
  any lint that refuses a build which would lose it.
- **client** -- what a pkg that reads the schema does with it: install,
  verify, compose.
- **other surfaces** -- every artifact besides the manifest that must carry
  it: the resolve-index body encoding, the pkg-cli index cache codec, the
  payload, composers, offline bundles.
- **tests** -- the golden-bytes test for the empty form, a round trip for the
  used form, and the client behaviour.

## Schema features

### Schema 1

| name | status | features |
|---|---|---|
| baseline | landed (every manifest to date) | everything in [`format.md`](format.md) as of 2026-11-10: `[package]`, `[payload]`, `[deps]` with namespaced capabilities and `abi` attributes, `[multi-installable]`, `[drops]` (sysusers, tmpfiles, preset), `[license]`, `[meta]`, `[[files]]` with mode, uid, gid and build_id, `[signature]` |

Schema 1 has no line 1. Its manifests are every `pkg-meta` published before
the first row below lands.

### Schema 2 (planned)

#### file-capabilities

- **schema** -- 2.
- **name** -- `file-capabilities`.
- **status** -- planned. Nothing emits it; `derive` has no rule for it.
- **manifest surface** -- an optional `caps` key on a `type = "regular"`
  `[[files]]` entry. The value is the file's `security.capability` extended
  attribute. Open: its spelling. Either the raw `vfs_cap_data` revision-2
  structure as lowercase hex (exact, no parser beyond hex), or a strict subset
  of the libcap text form (`cap_net_raw=ep`, readable in review). Revision 3
  (a namespaced root uid) is refused: a distribution file has no user
  namespace. Canonical position: after `build_id`.
- **used when** -- any regular file entry carries a non-empty `caps`.
- **empty form** -- no `caps` key on any entry. Such a manifest stays schema 1.
- **producer** -- staging captures `security.capability` from the install tree
  (pkg-sandbox already keeps `CAP_SETFCAP` in the build set, so a recipe's
  `setcap` succeeds). Today that xattr is dropped silently when the payload is
  packed; the autobuilder must either record it in `caps` or refuse the build,
  and a lint names the file. A capability on anything but a regular file is
  refused.
- **client** -- pkg-install applies the attribute after extraction and before
  the commit rename, and `pkg verify` compares it. The manifest, not the tar,
  is the source of truth: the payload keeps carrying no xattrs, so payload
  bytes and their reproducibility do not change.
- **other surfaces** -- the resolve-index v2 body for schema 2 appends the
  `caps` value per regular file entry it retains; `pkg_format::index` decodes
  it for schema 2 bodies only. The pkg-cli index cache codec follows. The
  disk and squashfs/erofs composers must write `security.capability` while
  still dropping every other xattr (`compose-squashfs` passes `-no-xattrs`
  today). Offline bundles carry the manifest unchanged.
- **tests** -- golden bytes: a manifest with no `caps` is identical to the
  schema-1 writer. Round trip with `caps`. An older pkg stops on it. Install
  sets the attribute; verify catches its removal; a composed image keeps it
  and no host label.

The motivating cases are binaries that are setuid today only for one
capability (`ping` for `cap_net_raw`, `newuidmap` and `newgidmap` for
`cap_setuid` / `cap_setgid`).

## Client rules (not schema features)

These change what pkg does without changing a manifest byte. A client that
predates the change reads every manifest and applies the old rule, so the
manifest schema cannot gate them. Their gate is the repo's floor on pkg,
`min_pkg` in its pins file ([`manifest-schema.md`](manifest-schema.md), "A
floor on pkg: `min_pkg`"), and like a manifest's schema **the floor is
derived, never stated**. Nothing in a registry or a recipe sets it. The
producer computes it from the repo's content, against the table below, so
the floor rises exactly when a repo publishes something an older pkg would
get wrong, and a client rule and the repo change relying on it ship in one
roll.

The cautionary case is 2026-10-13: glibc 2.44-9, about 330 new
`glibc/locale/*` subpkgs, was published 38 minutes after the pkg 0.0.84
that excluded them from a bare name, so clients still on 0.0.83 installed
them all. Derived, that roll's floor would have been 0.0.84, and every
0.0.83 client would have upgraded pkg first.

### The change table

Each change to a client rule is a row. A rule is the thing pkg applies (the
`NON_RUNTIME` classes, the trigger ruleset); a change is one edit to it. A row
carries:

- **rule** -- which rule changed, and where it lives in code.
- **change** -- what changed: a class added, a glob added, a constraint shape
  reinterpreted.
- **since** -- the pkg release that ships the change, as `x.y.0`. A change to
  a client rule is a minor release, which is why a floor's `z` is `0` by
  convention.
- **relied on when** -- the predicate over a repo's published content that is
  true when an older pkg would get that content wrong: a pinned subpkg of
  the added class, a pinned file the added glob matches. It is narrow on
  purpose. A repo that never publishes such content never takes the floor.
  Where no narrower predicate is honest -- a change to how every require is
  matched -- it is `always`, and every repo's floor rises from the first roll
  after the change.
- **fingerprint** -- the rule's state after the change: the literal value for
  a small rule (the `NON_RUNTIME` list), a sha256 of a canonical rendering for
  a large one (the trigger ruleset).

The table is code as well as text: `pkg_format::floor` holds the rows, each
with its predicate, beside `pkg_format::schema::derive`. A row here and a row
there land in the same commit. Server-side producers are built from the same
workspace, so they always know every change up to their own release.

**The fingerprint is what makes forgetting a row fail the build.** A unit test
compares each rule's live value with the fingerprint of its newest row, so a
commit that edits `NON_RUNTIME` or the trigger ruleset without adding a row
fails its own test run. The fix is the row, written next to the code being
edited, with `since` set to the next minor release.

**`since` must be a release that exists.** `make bump` and `make tag`
refuse a version below the highest `since` in the table, so a release
carrying a change is never tagged below the floor its content will derive.
They read it from `pkg-format/src/floor.rs` without building anything; a
pkg-format test keeps each row's `since: Version(x, y, z),` in the form they
read. A row is
written with the next minor version before that version is tagged, which
is exactly what makes the bump a minor one.

### Deriving the floor

repo-server derives a repo's floor when it rolls the repo's pins, from the
current manifests the pins name, at the same point it records each pin's
`"schema"`: the highest `since` among the rows whose predicate holds for that
content, written as the top-level `min_pkg` of `provisional_pins.json`. When
no row holds, the key is absent, and the file is byte-identical to one written
before floors existed. A blessed `pins.json`, where one is published, carries
the floor of the provisional pins it blesses.

The floor is per repo and covers that repo's content only. A client takes the
highest floor in its chain, so content relying on a rule raises the floor
wherever it is published, and a repo that carries none of it states none.
Each roll derives the floor afresh; it falls again once nothing pinned relies
on the row, though with rows only ever added and content rarely withdrawn, in
practice it only rises.

**A floor needs a pkg that meets it.** A repo whose floor is above every `pkg`
its consumers can install stops them all ("no pkg 1.1.0 or later is published
yet"). So the floor is gated where the topology is known: the dispatcher's
pins roll, the one place every pointer advance goes through, never lets a
roll raise a repo's floor above the `pkg` its stream pins.

- **The ceiling** is the highest `pkg` pinned across the rolling repo's stream
  (the repo alone, when it is in none), taking the rolling repo's own pins as
  this roll leaves them, so a roll that advances `pkg` itself counts the new
  one. No `pkg` pinned anywhere is no ceiling: only a floor already published
  stands.
- **The allowance** is the ceiling or the floor the repo already states,
  whichever is higher. A floor the repo already publishes is not made worse by
  rolling, so it never freezes the repo.
- **Each name the roll advances** is derived on its own, from the manifests of
  its new N-V-R. A name whose floor is above the allowance is held at the
  N-V-R it had (or left out, when it had none), and the roll goes on with the
  rest; the dispatcher logs the hold, naming the floor and the ceiling. The
  build stays in the archive, so nothing is rebuilt.
- **A hold lifts by itself.** Once the stream pins a `pkg` at or above the
  floor, the next reconcile advances the held name to the N-V-R its registry
  pins, the way it carries any archived re-pin forward.

The pkg carrying the change ships in the roll that first relies on it, or
before -- never after; shipping it after only delays the relying content.
This is the counterpart of the gate keeping `pkg`'s own closure readable at
the previous schema.

### The rules

#### Subpkg expansion

- **What** -- which subpkgs a bare name means: everything the winning
  repository carries except the `NON_RUNTIME` classes (`debug`, `debugsrc`,
  `source`, `man`, `doc`, `info`, `lang`, `dev`, `staticdev`, `server`,
  `locale`, `python`, `perl`, `bash`, `lua`), plus `[install]
  include_subpkgs`. See [`naming.md`](naming.md).
- **Where** -- `compose_disk::NON_RUNTIME` (`compose-disk/src/selection.rs`),
  used by `pkg_cli::common::subpkg::select_runtime` and every composer.
- **Fingerprint** -- the `NON_RUNTIME` list, literally.
- **Changes** --
  - `locale` added. Since 0.0.84 (commit 91bdaa7f, 2026-10-13; it predates
    the `x.y.0` convention). Relied on when a current manifest's subpkg class
    is `locale`.
  - A class removed makes older clients skip content newer ones install; its
    row is relied on when a subpkg of that class is pinned.

#### Trigger ruleset

- **What** -- the fixed, system-owned `(watch-glob, command)` rules that run
  after a transaction. Packages do not author triggers; they drop files where
  a rule watches. See [`triggers.md`](triggers.md).
- **Where** -- `triggers-core/src/default.rs`.
- **Fingerprint** -- sha256 of the ruleset's canonical rendering.
- **Changes** --
  - The ruleset as listed in [`triggers.md`](triggers.md) is the baseline: no
    row, no floor.
  - A rule or glob added: relied on when a current manifest has a file the new
    glob matches. A rule changed or removed: relied on when a file its old
    glob matched is pinned, or `always` where the change is to the command.

#### Dependency matching

- **What** -- how a `requires` constraint is matched against a provider:
  version comparison, `abi` attribute floors, namespace semantics.
- **Where** -- `pkg-resolve`.
- **Fingerprint** -- none yet: matching is code, not data. Until a row needs
  one, a change here is caught in review, not by a test.
- **Changes** -- a change in meaning of an existing constraint shape is
  relied on when a pinned manifest uses that shape, else `always`. A new
  constraint shape or capability namespace an older parser refuses is a
  schema feature instead (A), not a row here.

#### Tombstones

- **What** -- a pins-file `tombstones` entry removes the named package on
  upgrade ([`tombstones.md`](tombstones.md)).
- **Where** -- pkg-cli `upgrade`, once implemented.
- **Changes** -- the first row is the release that implements removal.
  Relied on when the repo's pins file carries a `tombstones` entry: a client
  older than that would hold the package forever.

### Changing a client rule

1. Write the row here: rule, change, `since` the next minor release, the
   predicate, the fingerprint.
2. One commit: the rule change, its row in `pkg_format::floor`, the predicate,
   and a test that content relying on the change derives the floor and
   content that does not derives none.
3. Tag that minor release; ship it. The roll that first publishes content
   relying on the change derives the floor, and the pins roll holds that
   content back until the stream pins a pkg at or above it.

## Producer changes (neither)

Classify rules, autodep passes, probe policy, toolchain flags, recipe tables,
and which subpkg a file lands in are producer changes. They change manifest
content within the current schema and need no client gate, with two
exceptions that make them B changes as well:

- a classify change that creates a subpkg in a class a client rule treats
  specially (a new `NON_RUNTIME` class, a new class that should be one);
- a change that drops files into a path a trigger rule only newer clients have.

## Making a client rule manifest data

A B rule can become an A feature by moving it into the manifest: for example a
`class` key in `[package]` stating whether a subpkg is runtime, instead of the
client deriving that from the subpkg name. An older client then refuses
manifests that carry it instead of applying a stale rule. The cost is that a
feature used by every manifest raises every manifest's schema at once: a flag
day, safe only once every client reads the new schema. No rule has been moved
so far.

## Other versioned artifacts

These carry their own versions, separate from the manifest schema. Listed so a
change to one is not mistaken for a schema change, and so their compatibility
rules sit in one place.

- **resolve-index container** -- `pkg_format::index::VERSION` (v1) and
  `VERSION_V2`. Each version is published under its own target name and an
  older client never reads a newer container. v1 stays published for years;
  the producer withdraws it rather than write it partially. See
  [`repo.md`](repo.md).
- **pkg-cli index cache** -- `index_codec::VERSION`, local to a client. A bump
  orphans old cache entries; nothing crosses a machine.
- **provenance records** -- `pkg_format::provenance` `schema`, per record,
  with its own back-compat rules.
- **pins files** -- `pins.json`, `provisional_pins.json`. Read with unknown keys
  ignored, so a new key (`consumes`, `stream`, `min_pkg`, a retired-names list)
  is invisible to an older client. That is safe for informational keys and is
  exactly why a key a client must act on needs the client shipped first.
- **current.json** -- parsed with unknown fields refused
  (`pkg-tuf/src/current.rs`). A new field there breaks every older client
  before any schema check can run, so it needs the publish-both-forms
  transition `repo.md` describes, never a plain addition.

## Adding a schema feature

1. Write the row here with status `planned`, every field filled in or marked
   open.
2. Settle the open points; update [`format.md`](format.md) with the manifest
   surface.
3. One commit in pkg-format: the parser and writer for the surface, the
   `derive` rule, `SCHEMA` raised if this is the schema's first feature, the
   index body encoding, and the tests the row lists.
4. Producer and client support in their own crates, each in its own commit.
5. Before any repo publishes a manifest that uses it: every client runs a pkg
   with this `SCHEMA` or the automatic self-upgrade, and the producer gate that
   keeps `pkg`'s own closure at the previous schema is in place
   ([`manifest-schema.md`](manifest-schema.md)).
6. Mark the row `landed` with the pkg version and commit.
