# Manifest schema versioning

A `pkg-meta` states which schema it is written in, and every `pkg` knows the
range of schemas it reads. A client that meets a manifest newer than it
understands says so, and says what to do, instead of failing with a parse error
or quietly holding the package. A client that meets one older than it still
supports refuses it by name. This document is the contract; it binds
[`format.md`](format.md) (the manifest), [`repo.md`](repo.md) (the resolution
index), pkg-state (installed records) and the offline bundles.

## Why

The manifest parser is strict: every table rejects unknown keys
(`deny_unknown_fields` throughout `pkg-format/src/parse.rs`). That is right for
integrity, and it makes any additive change fatal to older clients: a new key
in a manifest reads as `unknown field`, which is indistinguishable from
corruption. The client cannot tell "this is newer than me" from "this is
broken", so it can tell the operator neither.

The resolution index has the same shape one level up. `pkg_format::index`
carries a `VERSION` and refuses any other, and a client that cannot use the
index falls back to fetching manifests one by one, which it refuses past
`MAX_MANIFEST_WALK` on a large repo. An index version bump therefore cuts an
old client off entirely, including from the one upgrade that would fix it.

## The contract

### Line 1

**A schema-N manifest, N >= 2, begins with the line `schema = N` at byte 0.**
A manifest that does not begin with `schema = ` is schema 1. Every manifest
published before this document is schema 1 and stays valid with no rewrite and
no re-signature: its canonical bytes are unchanged.

The grammar is exact: the ASCII bytes `schema = `, a decimal integer with no
leading zero, `\n`. No whitespace before it, no comment, no other spelling.
`schema = 1` is refused as non-canonical -- schema 1 has exactly one spelling,
the absent line.

The rule is about bytes, not TOML. A client reads line 1 before it parses
anything, so the rule holds for every future schema, including one that changes
more than TOML can express. Line 1 is also a valid TOML top-level key, so a
schema-N manifest is still a TOML document while the format stays TOML.

Line 1 is part of the canonical bytes, so the signature covers it. Stripping it
to pass a schema-2 manifest off as schema 1 breaks the signature.

### The schema is derived, never stamped

**A manifest's schema is the lowest schema that can express its content.** The
writer computes it from the features the manifest uses; producers never set it.
The parser computes it again and refuses a manifest whose line 1 disagrees, in
either direction:

- declared lower than derived: the manifest uses a feature its schema does not
  have;
- declared higher than derived: non-canonical, since a lower spelling exists.

So the schema is a function of the content, and two builders that produce the
same content produce the same line 1, whatever schema each could write. That is
what keeps reproducibility independent of the client's version: a rebuild by a
newer `pkg` of a package that uses no new feature derives the same schema as the
original build and compares equal. Stamping the writer's current constant
instead would make every rebuild by a newer client diverge on line 1 alone.

The corollary every schema bump must honour: **a feature raises the schema only
when it changes the bytes.** A new field whose value is empty or absent stays
out of the canonical form (the shape `[meta]` already has -- see
[`format.md`](format.md#human-facing-metadata-meta)), so a manifest that does not
use it derives the old schema and is byte-identical to what the old writer
produced.

Derivation has one limit: a change that reinterprets an existing field without
adding one cannot be seen in the content. Such a change needs an explicit
marker and is out of scope until one is proposed.

The schema is not a field of `pkg_format::Manifest`. It is computed from the
struct on write and checked against it on read, so nothing constructs, copies
or compares it, and the rebuild comparison
(`pkg provenance rebuild`, `manifest_content_delta`) compares content alone.

### Constants

`pkg-format` hardcodes the range it reads:

```rust
pub const SCHEMA: u32 = 1;      // newest schema this build reads and writes
pub const SCHEMA_MIN: u32 = 1;  // oldest schema accepted from a repo
```

`SCHEMA` rises with the first feature of a new schema, in the same commit that
adds the feature's parser, writer and derivation rule. `SCHEMA_MIN` rises only
by the retirement procedure below. Server-side readers (repo-server,
dispatcher, designer, repo-search, dispatch-web) are built from the same
workspace and move with the constants; the contract exists for clients built
from an older one.

### Errors

The schema check runs before the strict parse, in `pkg_format::parse` and
`pkg_format::parse_head` alike, and reports through dedicated variants rather
than a parse error:

- `SchemaTooNew { found, supported }` -- `found > SCHEMA`. The answer is a newer
  `pkg`.
- `SchemaRetired { found, min }` -- `found < SCHEMA_MIN`. The build is too old to
  install.
- `SchemaMismatch { declared, derived }` -- line 1 disagrees with the content.
  The manifest is malformed.
- `InvalidSchemaLine(why)` -- a line 1 that starts `schema = ` but breaks the
  grammar, or a `schema` key anywhere but line 1. The manifest is malformed.

`parse` applies the repo range (`SCHEMA_MIN..=SCHEMA`); `parse_installed`
applies the installed-state range (`1..=SCHEMA`) and is what pkg-state reads
its records with.

Callers decide on the variant, never on message text.

### Features by schema

The features each schema adds, the entry format a feature is specified in, and
the client changes that are not schema changes and need a different gate, are
in [`manifest-schema-register.md`](manifest-schema-register.md). Schema 1 is
everything in [`format.md`](format.md) as of 2026-11-10; the first planned
schema-2 feature is file capabilities.

## The resolution index

The index becomes a container that can hold entries newer than its reader.

**Container v2.** Each entry is a fixed header -- schema, name, subpkg, version,
release, arch -- followed by a length-prefixed body: the index encoding of a
manifest of that schema. A decoder that meets an entry whose schema is above
its `SCHEMA` skips the body and keeps the header as a **stub**: the coordinate
exists, is pinned at that N-V-R, and needs a newer `pkg`. Body encodings are
additive per schema, as the manifest is, so a decoder reads every body at or
below its `SCHEMA`.

An entry below `SCHEMA_MIN` is a stub too, marked retired. An entry whose body
does not decode exactly, or whose schema disagrees with what its content
derives, fails the whole index: that is a malformed artifact, not a newer one.

A schema bump then never needs a container bump. The container's own version
rises only when the container changes, and each container version is published
under its own target name, so a producer can serve every version a live client
reads.

**Transition.** v1 stays at `metadata/resolve-index`; v2 is published beside it
at `metadata/resolve-index.v2`. A client reads the newest container it knows
that `targets.json` lists. v1 cannot encode a schema-2 manifest, so **no schema-2
manifest is published until v1 is retired**, which happens once every client
runs a `pkg` that reads v2. A client older than this document never sees a
schema it cannot read. The v1 encoder enforces the rule: it panics on a
manifest above schema 1 rather than leave it out, since an index missing one
pinned subpackage tells a client that subpackage was shed.

**The rule is enforced by the producer, not left to discipline.** Withdrawing
v1 around a newer manifest is not safe: a pre-1.0 client with warm caches
falls back to fetching the few manifests it lacks, skips the newer one as
unreadable and upgrades everything else around it -- the partial upgrade this
document exists to prevent -- and a cold one is refused on a large repo, unable
even to upgrade pkg. So a repo publishes v1 until it is retired by an explicit
setting (`Repo::without_index_v1`), and while it does, `publish_layer` rejects
any item above schema 1 before writing anything; the roll's index build
refuses one too, as a backstop. Only a repo with v1 retired publishes v2 alone,
and its next roll unpins and removes the v1 earlier rolls left. Retiring v1 is
a release decision taken once every client reads v2.

A client reads v2 and falls back to v1 when v2 cannot be fetched or decoded:
a repo still publishing v1 holds nothing above schema 1, so no stub is lost. An
index that names one manifest twice is not believed, since a duplicate can make
the count agree while a sibling subpkg goes unnamed and reads as shed.

**Without an index**, a client fetching `pkg-meta` per key applies the same
line-1 check per manifest, and a too-new manifest becomes the same stub.

## Client behaviour

### A too-new manifest in the chain

A stub is a package the chain *does* pin, at a build this client cannot read.
It folds into the chain's existing `incomplete` set (a name whose winning repo
has a manifest the client could not read), with the schema as the reason:

- it is never installed, converged or treated as missing;
- above all, it is never grounds to remove: a subpackage whose new manifest is a
  stub is not "a subpackage the pin no longer carries", and `pkg upgrade` holds
  it rather than emitting `Goal::Remove`;
- every command that reads the chain reports it on its own line, never folded
  into "no repo in the chain pins these":

      needs a newer pkg (schema 2, this pkg reads 1): foo, bar -- run: sudo pkg upgrade pkg

  printed once per command, however many times the command builds the chain.
  When the `pkg` the chain pins is the one already installed, that advice goes
  nowhere, and the line and every refusal say instead that no pkg reading
  that schema is published yet.

**The pin file says it too, for the cheap tier.** `pkg check-update` by
default reads only each repo's pin file, never the index, so a stub is
invisible to it. The producer therefore records a `"schema"` key on every pin
whose current manifests derive above schema 1 -- the highest schema among the
name's subpkgs -- and on no other pin, so a repo where everything is schema 1
publishes the pin file it always did. A client reads the key the way it reads
a stub.

**While the chain carries any such name, nothing is installed or upgraded from
it: the client stops, or it upgrades pkg.** A partial upgrade that holds the
unreadable names and converges the rest can move a binary onto a library that
stays behind, and a system in that state may not boot. So `upgrade`,
`upgrade --to`, `stage-update`, `install` (versioned or not) and
`offline bundle-create` refuse before planning, naming every such package and
the fix, and change nothing. Commands that only read (`list`, `info`) still
answer, with the line above. `check-update`, in either tier, reports what
`pkg upgrade` can do: the line, and of the available updates only `pkg`
itself (exit 100); with no newer `pkg` published, nothing can be applied, and
it fails with the same refusal `pkg upgrade` gives (exit 1).

The one exception is the way out: a command scoped to `pkg` itself
(`pkg upgrade pkg`, `pkg stage-update pkg`). It is refused when `pkg` itself is
one of the unreadable names, and its plan is refused, `--force` or not, if it
would install, upgrade or remove any of them, or if anything in `pkg`'s own
runtime closure is one of them -- holding it would let `pkg` move without what
it runs on. The producer keeps that from happening (see the self-upgrade
constraint under "A floor on pkg: `min_pkg`").

The stop rule reads the configured repos, never the local pins in front of
them: a name held by a pin in pkg-pins.d(5) whose repo build is unreadable
still stops the command, and a local pin on `pkg` itself is named as what
stands in the way rather than hiding that a newer `pkg` is published. The
refusal names the repos carrying the unreadable packages, so one third-party
repo holding every update back can be found and parked
(`pkg repo disable`). `pkg compose` and `pkg bundle create` stop as well: what
they build is installed somewhere else.

The client's index cache is keyed on the `SCHEMA` and `SCHEMA_MIN` of the
`pkg` that wrote it, so a `pkg` that reads more never inherits an older one's
stubs, and one with a higher floor never its below-floor manifests.

**A self-upgrade converges `pkg`'s whole runtime closure, not `pkg` alone.**
The libraries `pkg` links are bare-soname providers (`libc.so.6`,
`libgcc_s.so.1`): their requires carry no floor, so any installed build
satisfies them, and a resolver asked only for `pkg` leaves them where they are.
A `pkg` built against a newer glibc than the client has would then install,
commit, and fail to start -- with nothing left to run `pkg rollback`. So the
scoped command first resolves the pinned `pkg` closure against the chain as a
fresh install, and converges every installed subpkg of every name in it onto
its pin, as a bare upgrade would converge them. Whole names, so a library
moves with its `data` and `bin` siblings rather than tripping their `=`
requires.

**Any transaction that installs or replaces `pkg/bin` proves the new binary
works before it counts as done** -- an upgrade, `pkg install pkg=<build>`, a
`pkg rollback`, an offline or bundle apply alike. The outgoing `/usr/bin/pkg` is
copied aside first. After the commit, the process that applied it -- the old
`pkg`, still running from the inode it was started from -- runs the new
`/usr/bin/pkg history`, which starts the binary, reads the configuration and
opens the installed records read-only. `--version` alone would pass a `pkg`
too old to read records a newer one wrote, which would then lock every later
command out. If the check fails, the transaction is undone in-process, as
`pkg rollback` would, and `pkg` alone is pinned at its previous build: the
next upgrade does not repeat the attempt, and everything else stays free to
move. If the undo itself cannot run -- no network, the old build evicted
from the repo -- the saved binary is put back over `/usr/bin/pkg` directly, so
a working `pkg` remains; its records then still name the new build until a
`pkg rollback` with the repos reachable, and the error says so. The undo of an
undo is never checked again, so a broken restore cannot loop. This covers what
convergence cannot foresee, such as a producer that published a `pkg` against
a library build it never published. Only a live system is checked: a
transaction into another root (`pkg compose`, a test root) cannot run that
root's binaries without entering it.

**A bare `pkg upgrade` upgrades `pkg` first when it cannot do the upgrade
itself.** A new `pkg` release is otherwise nothing special: it moves with
everything else, in one transaction, under the binary check above. But while
the chain publishes a name this `pkg` cannot read, or states a floor above it
(`min_pkg`, below), and pins a `pkg` build other than the installed one that
can do the upgrade, a bare `pkg upgrade` on the live system first
runs the scoped self-upgrade above as a transaction of its own, closure
convergence and binary check included. Once that has committed and the new
binary has run, the process replaces itself (`execve`) with the new
`/usr/bin/pkg` under the same arguments, and the new `pkg` plans and applies
the rest. A schema the old `pkg` cannot read then stops nothing once a `pkg`
that reads it is published. Doing this on every `pkg` release would cost a
second transaction and a re-exec for nothing: the old `pkg` reads the chain
and plans the upgrade correctly. A client rule that changed with no format
change (the 2026-10-13 glibc locale expansion) is the one case the client
cannot see for itself; the repo says it with `min_pkg`.

- **Once per command.** The new process runs with `PKG_UPGRADED_FROM` set to
  the version-release it replaced, says so, and never upgrades `pkg` first
  again, even if the chain moved in between.
- **What holds `pkg` holds the step.** A local pin on `pkg` leaves the chain
  answering with the installed build, so there is nothing to do first. A
  self-upgrade the stop rule refuses (`pkg` itself, or a name in its closure,
  is unreadable) fails the bare upgrade with that refusal, as before.
- **A failed step stops the command.** Nothing else is changed. A new binary
  that does not run is undone and pinned as above, so the next `pkg upgrade`
  holds `pkg` and moves the rest with the old one. If the re-exec itself
  fails, the error says `pkg` was upgraded and to run the upgrade again.
- **Each transaction confirms on its own**, at the level its own plan calls
  for. Under `--json` the self-upgrade's plan and result documents come
  first, the plan carrying `"pkg_first": true`; the new process emits its own.
- **`--dry-run` shows the first step only.** It prints the self-upgrade's plan
  and says the rest is planned by the new `pkg` once it is installed: the old
  one cannot say what the new one will do.
- **Only a bare `pkg upgrade`.** A scoped upgrade, `upgrade --to`, `install`,
  `rollback` and `offline` act with the running `pkg`. `stage-update` stages
  what the running `pkg` would apply; the upgrade that applies it upgrades
  `pkg` first and fetches whatever the new plan adds.

A client older than this rule (1.0.0 and before) still applies a bare upgrade
with its own rules, and `pkg upgrade pkg` stays the way to move it.

### A retired manifest

A repo manifest below `SCHEMA_MIN` is refused with `SchemaRetired`, naming the
coordinate. `pkg upgrade --to`, `pkg rollback` and a versioned install that
would land on such a build are refused; the chain's pins never name one (see
retirement).

### Installed state

pkg-state stores the canonical bytes the repo served and parses them with the
same `pkg_format::parse`. Installed records follow a different floor than repo
manifests: **pkg-state reads every schema from 1 to `SCHEMA`, forever.** Raising
`SCHEMA_MIN` must never make `pkg` unable to read the system it is about to
upgrade, and an installed record cannot be rewritten to a newer schema: its
signature covers its bytes.

An installed record above `SCHEMA` means a newer `pkg` managed this system and
`pkg` was then rolled back. That is reported as such, naming the package and the
schema, never as a parse failure.

### Offline bundles

The manifests inside a `.pkgtar` follow the per-manifest rule. A bundle carrying
a manifest above the reader's `SCHEMA` is reported the same way, by coordinate.

## Retirement

No schema is retired today. The procedure is fixed now so that retiring one is a
constant and a producer policy, not new code.

To retire every schema below N:

1. **Producer first.** Every build any repo's pins name is republished at schema
   N or above -- a rebuild of everything the pins name. repo-server then refuses
   to roll pins that name a manifest below N.
2. **Then the client.** A `pkg` with `SCHEMA_MIN = N` ships. Installed packages
   below N are still read (installed-state floor) and converge onto their
   rebuilt builds like any other upgrade.
3. **History stays readable as data, not as installs.** Builds below N remain in
   `archive.json` and keep their provenance and source retention (see
   [`repo.md`](repo.md)); a client lists and verifies them but will not install
   them.

The precondition makes retirement safe for the fleet: by the time a client
refuses schema N-1 from a repo, no repo pins one.

## A floor on pkg: `min_pkg`

With this contract a format change needs no floor: a client that meets a
manifest above its `SCHEMA` knows by itself that it must upgrade `pkg` first.
What it cannot know is that a newer `pkg` plans the upgrade differently with
no format change -- the 2026-10-13 glibc locale expansion, where pkg 0.0.84's
new rule had to be installed before glibc 2.44-9 was published. The old `pkg`
reads every manifest of such a roll, and nothing tells it that it would plan
the upgrade wrongly. So the repo says it, in its pins file (`pins.json` and
`provisional_pins.json`):

```json
"min_pkg": "1.1.0"
```

- **The value is `x.y.z`**, three dot-separated decimal integers with no
  leading zeros, and no release. By convention `z` is `0`: a `pkg` release
  that changes how an upgrade is planned is a minor release, and the floor
  names it.
- **Missing means no floor**, and everything works as it does today. Most
  rolls never carry one. Only the repos that publish a floor count, and the
  chain's floor is the highest of them; a repo without one (a third-party
  repo, a local directory) changes nothing.
- **Malformed is refused.** A `min_pkg` that is present but not a string of
  that form fails the chain build, naming the repo. The file is signed, so
  only a producer bug writes one, and ignoring it would bring back the
  wrong-rules upgrade the key exists to prevent.
- **It is compared with the running `pkg`'s own version**, the release it
  was built from (`pkg --version`), by its first three components: a
  development build `1.0.6-12-g1a2b3c4` counts as `1.0.6`. A version that does
  not parse counts as below every floor.

Below the floor the client acts exactly as for a name it cannot read: the
floor is the stop rule's second reason. Every command that plans from the
chain refuses, naming the floor, this `pkg`'s version and the repos stating
it, and changes nothing; a command scoped to `pkg` is the way out. A bare
`pkg upgrade` upgrades `pkg` first (above) when the chain pins a `pkg` at or
above the floor, and otherwise refuses: no `pkg` that meets it is published
yet. `check-update` lists only `pkg`, or fails the same way. Every command
reading the chain says it once:

    needs pkg 1.1.0 or later (this is 1.0.6) [Sandcastle-Common] -- run: sudo pkg upgrade pkg

The key is additive, so a client older than the one that reads it ignores it
and plans as before: a floor only binds clients that carry this rule, which
is why it shipped in a client release before any repo publishes one.

Like a manifest's schema, **the floor is derived, never stated.** repo-server
computes it when it rolls a repo's pins, from the manifests the pins name,
against the table of client-rule changes in
[manifest-schema-register.md](manifest-schema-register.md): the highest
release among the changes that content relies on. No registry or recipe sets
it, a test fails the build when a client rule changes without a row, and
the pins roll holds back any name whose new build would raise the floor above
the `pkg` its stream pins. With that, a planning-rule change and the repo
change relying on it can be published together: the content waits for the
pkg, never the other way round.

The self-upgrade path has one constraint this contract creates: **`pkg` and its
dependency closure must stay readable by the previous `SCHEMA`** in the roll
that first publishes a schema, or the client that needs the upgrade cannot read
the upgrade. This is a producer gate, not advice: promotion refuses a roll in
which `pkg` or anything in its closure is above the previous schema. Without it
the self-upgrade is refused and a client is left with a hand install.

## Testing

- **Golden bytes:** for every row of the feature table, a manifest that does not
  use the row's features is byte-identical to the previous schema's writer
  output, and its derived schema is the previous one.
- **Recognition:** a manifest declaring `schema = SCHEMA + 1` with a key this
  build does not know yields `SchemaTooNew`, never `unknown field`, through both
  `parse` and `parse_head`.
- **Line 1:** `schema = 1`, `schema = 0`, a leading zero, a non-integer and a
  missing newline fail with `InvalidSchemaLine`; a declaration behind a leading
  space, a comment or a blank line is misplaced and fails the same way; a
  declaration that disagrees with the content fails with `SchemaMismatch`.
- **Floors:** the range check is a function of `(found, min, max)` and is tested
  at arbitrary bounds, so `SCHEMA_MIN > 1` is covered before anything sets it.
- **Index:** a v2 index holding an entry above the decoder's `SCHEMA` decodes
  with that entry as a stub; `pkg upgrade` against it holds the stub's installed
  subpackages and reports them under `needs_newer_pkg`.
- **Signature:** removing line 1 from a signed schema-2 fixture fails
  verification.

## Implementation order

1. This document; pointers from [`format.md`](format.md) and [`repo.md`](repo.md).
2. **pkg-format:** the constants, the line-1 probe, the three error variants,
   derivation (trivially 1 today), index container v2 with stubs. No change to
   `Manifest` or any other public struct.
3. **repo-server:** publish `metadata/resolve-index.v2` beside v1.
4. **pkg-cli, pkg-state:** read v2; fold stubs into `incomplete` with the
   schema reason; the `needs a newer pkg` report; the installed-state error.
5. Retire index v1 once every client reads v2. Only then may `SCHEMA` rise.
