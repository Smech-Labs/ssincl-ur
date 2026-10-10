# Transaction history, rollback and local pins

A machine remembers what it did. Every committed transaction gets a local
sequence number, a record of what changed, and a snapshot of what was
installed afterwards. `/var/log/pkg.log` carries one line per transaction,
keyed by that number. `pkg history` reads the records, `pkg rollback`
converges onto a snapshot, and `/etc/pkg/pins.d` makes the result stick.

This is the local half of reverting. The producer half -- how far back a
repo still serves a build, and generation-stamped repo pin snapshots -- is in
[`downgrades.md`](downgrades.md), "Open: how far back a revert can reach".
"Go back to what the distro shipped on Tuesday" is that half; "undo what I
just did" is this one. Neither subsumes the other.

## The three pieces and how they meet

```
pkg install / upgrade / remove / rollback / ...
        |
        v
pkg-install apply  ->  pkg-state commit  ->  history/<seq>.toml        (record)
                                         ->  history/<seq>.snap.toml   (snapshot)
                    ->  /var/log/pkg.log line  "#<seq> ..."
                                                  |
pkg history  <------------------------------------+
pkg rollback --to <seq>  ->  converge onto snapshot <seq>
                         ->  /etc/pkg/pins.d/rollback-<seq>.toml       (pins)
pkg upgrade  ->  chain: pins.d first, then the repos
```

- The **record** is the authority: one per committed transaction, written by
  the commit itself, so it can never disagree with `installed/`.
- The **log** is a derived, append-only, one-line-per-transaction view for
  people and `grep`. Its `#<seq>` is the record's number.
- The **snapshot** is the whole installed set plus the selection roots after
  the transaction: the thing a rollback converges onto, and what
  `pkg history export` writes out as a pins file.
- **Local pins** are operator intent in `/etc`: "for this name, this exact
  build", above every repo in the chain. A rollback writes them by default so
  the next `pkg upgrade` does not quietly undo it.

## The record

### What counts as a transaction

Anything that commits a change to the installed set or the selection roots.
A transaction that changes neither writes no record and takes no number: a
no-op `pkg upgrade` leaves no trace, by design. Reinstalling the identical
build (same label, digest and variant) is not a change either. It rewrites
the manifest and records nothing, which keeps a recomposed tree identical
to the first compose.

Roots change inside the transaction, not beside it. Until now pkg-cli wrote
`roots.toml` after the manifest commit, independently, accepting benign skew.
A history record cannot accept that skew: a record taken at the manifest
commit would show the roots from *before* `pkg install foo` made `foo` a root.
A rollback onto it would then demote `foo` to a dependency, and the next
`autoremove` would take it. So the roots write joins the manifest commit,
staged and renamed by the same protocol. A roots-only change (`pkg install`
of something already installed) is a transaction like any other, with kind
`roots`.

### The sequence number

One integer per state root, monotonic, never reused. It is allocated under
the store lock as one more than the highest record or snapshot present.
Pruning never deletes the newest record, so the maximum never goes
backwards. It is local
and means nothing on another machine. A composed image starts its own count,
and the machine booted from it continues that count.

This is the FHS carrier of the per-composition sequence `downgrades.md`
calls for, "stamped into the machine's local transaction ledger". It orders
*this machine's* deployments. It is never compared with anything a repo
publishes.

### Contents

`<state-root>/history/<seq>.toml`, `<seq>` zero-padded to eight digits so
`ls` sorts:

```toml
schema = 1
seq = 48
time = "2026-10-02T14:03:11Z"
kind = "upgrade"
command = "pkg upgrade"
user = "root"
sudo_user = "sofar"
state_before = "sha256:..."
state_after = "sha256:..."

[[change]]
action = "replace"
name = "openssl"
subpkg = "lib"
from = { version = "3.5.1", release = 2, arch = "x86_64", sha256 = "..." }
to   = { version = "3.5.2", release = 1, arch = "x86_64", sha256 = "..." }

[[change]]
action = "install"
name = "htop"
subpkg = "bin"
to = { version = "3.4.1", release = 1, arch = "x86_64", sha256 = "..." }

[roots]
added = ["htop"]
removed = []
added_sets = []
removed_sets = []
```

- **Digests, not N-V-Rs, identify a build.** Two repos can publish one N-V-R
  with different payloads, so the N-V-R is the label people read and the
  digest is what a rollback converges onto. Each side also carries `variant`
  for a multi-installable package (`kernel`).
- **`action` is `install`, `remove` or `replace`.** There is no `upgrade` and
  no `downgrade`. Direction is a version comparison, and nothing on this path
  makes one (`downgrades.md`). A relabel (same digest, new label) is a
  `replace` whose `from` and `to` digests match.
- **`kind`** is a short word the caller chooses. pkg-cli uses the subcommand
  (`install`, `remove`, `autoremove`, `upgrade`, `upgrade-to`, `rollback`,
  `bundle-install`, `offline-apply`, `roots`). Compose uses `compose`, and a
  caller that sets nothing gets `apply`. It is for reading, never for
  deciding.
- **`command`** is the argv as invoked, joined with spaces and with each
  argument shell-quoted when it needs it. **`user`** is the invoking uid's
  name. **`sudo_user`** is `SUDO_USER` when the uid is 0. Both are
  informational: root can set either to anything.
- **`state_before` / `state_after`** are digests of the installed set (below)
  on either side. Consecutive records chain: one record's `state_after` is
  the next one's `state_before`. A break means something changed the store
  without recording it. That is an older `pkg`, a hand edit, or a restored
  backup. `pkg history` reports the break where it sits.
- **The repo generation is reserved, not recorded yet.** `downgrades.md`
  has the ledger stamp the registry generation a target was resolved from.
  Repos do not publish one yet ("Generation-stamped pin snapshots"). When
  they do, the record gains `[[repo]] name, generation` per repo the
  transaction resolved through, and the schema does not bump: older records
  simply lack it.
- **`schema` bumps only for an incompatible change.** A reader refuses a
  record or snapshot whose `schema` is newer than its own, naming the file
  and both numbers, instead of misreading it as a broken chain.
- A `rollback` record also carries `rollback_to = <seq>` and, when it wrote
  pins, `pins_file = "rollback-<seq>.toml"` and `pinned = [<name>...]`.

The record is written only for a transaction that commits. A transaction
that rolls back, or fails before its `applied` marker, leaves nothing.
Triggers run after the commit, and a trigger failure does not un-commit
anything. The record therefore stands, and trigger outcomes are not part of
it.

### The snapshot

`<state-root>/history/<seq>.snap.toml` is every installed subpackage after
the transaction, plus the full selection roots:

```toml
schema = 1
seq = 48
state = "sha256:..."

roots = { packages = ["vim", "htop"], sets = ["console"] }

[[installed]]
name = "openssl"
subpkg = "lib"
version = "3.5.2"
release = 1
arch = "x86_64"
sha256 = "..."
```

Entries are sorted by `(name, subpkg, variant)`, so an unchanged system
produces identical bytes. `state` is the sha256 of the entries' canonical
form: one line per entry, `name subpkg variant version-release arch sha256`
with `-` for no variant, joined with `\n`. The `state_*` fields of a record
are the same digest. Roots are not part of the digest: a roots-only
transaction leaves `state_before == state_after`.

This is pkg-state's own format, and it is deliberately not the offline
`PinsFile`. A pins file also carries the chain, the signer keys and a
hostname, which pkg-state does not know and a snapshot does not need.
`pkg history export <seq>` renders a snapshot as a `PinsFile`. The result
feeds `pkg upgrade --to` or `pkg offline bundle-create` like any exported
pins file.

### Atomicity

The record and the snapshot are written into the transaction's staging
directory before the `applied` marker, and renamed into `history/` when the
transaction settles, alongside the manifests. Crash recovery that rolls a
transaction forward finishes those renames; one that rolls back discards
them. So a transaction is in history exactly when it is in `installed/`.

### Reproducible composition

A composed image carries its own history, because a composer commits through
the same transaction. The record must not leak the build host. Under
composition `time` is the compose epoch (`SOURCE_DATE_EPOCH`, as for the
image's other stamps), and `command`, `user` and `sudo_user` are omitted. The
image's first records read as `kind = "compose"`. On a running system `time`
is the wall clock, unless `SOURCE_DATE_EPOCH` is set.

### Retention

Two knobs in `pkg.toml(5)`, `[history]`:

| Key | Default | Bounds |
|---|---|---|
| `keep_records` | 1000 | >= 1 |
| `keep_snapshots` | 50 | >= 1, <= `keep_records` |

pkg-cli prunes after each transaction it commits, under the store lock,
oldest first. The newest record and its snapshot are never pruned. A
composer never prunes. Pruning is the local revert horizon: it decides how
far back `pkg rollback` can reach, so it is policy, not housekeeping. It
must also agree with the repo-side revert horizon. A snapshot naming builds
no configured repo still serves is a target rollback refuses by name, not a
promise.

Sizes, for scale: 684 subpackages on ur-build.lan make a snapshot of about
100 KB, so the defaults cost a few MB. A record is a few KB.

## The log

`<rootfs>/var/log/pkg.log`, mode 0644, one line per committed transaction:

```
2026-10-02T14:03:11Z #48 upgrade sofar: 3 installed, 12 replaced, 1 removed -- pkg upgrade
2026-10-02T14:05:40Z #49 roots sofar: 1 root added -- pkg install htop
2026-10-02T14:10:02Z #50 rollback sofar: 12 replaced, 3 removed, 12 pinned -- pkg rollback --to 47
2026-10-02T09:00:00Z #1 compose: 684 installed
```

- **`#<seq>` is the join key.** `pkg history info <seq>` explains any line.
- Fields, in order: the record's UTC `time`, `#seq`, `kind`, the user, `:`,
  the counts, and `-- <command>` when a command was recorded. The user is
  `sudo_user` when present and `user` otherwise, and is absent when neither
  was recorded. Zero counts are omitted. Counts are `installed`, `replaced`
  and `removed` (subpackages), `root(s) added` / `removed` (package and set
  roots together), and, for a rollback, `pinned` (names written to
  pins.d).
- The command is escaped to one line: control characters become `\xNN`.
  Each line is a single `write(2)` on an `O_APPEND` descriptor, and only a
  apply holding its rootfs lock appends.
- **The log is derived and never consulted.** Nothing reads it to decide
  anything. pkg-install appends after the commit lands. A failed append is a
  warning, and the transaction stands. A crash between commit and append
  loses only the line. The next writer backfills the missing lines first: any
  record newer than the `#seq` on the log's last line is appended before its
  own line. An absent or empty log is a fresh start, never a reason to
  backfill all of history. That keeps a log rotated away, or deleted by an
  operator, from being rewritten.
- No rotation is shipped. A line is about 100 bytes, so a thousand
  transactions is about 100 KB.

The log lives under the rootfs a transaction lands on, not the state root.
A transaction against `--root /mnt/image` writes `/mnt/image/var/log/pkg.log`,
and a composed image carries its own log.

## Rollback

```
pkg rollback                 # undo the newest transaction
pkg rollback --to <seq>      # return to the state right after <seq>
```

### The target

The target is a snapshot: the installed set and the roots as they stood.
`pkg rollback` targets the state before the newest record, which is the
snapshot of the record before it. `--to <seq>` targets snapshot `<seq>`.

When that snapshot has been pruned but the records after it survive, the
target is derived. The derivation starts from the oldest retained snapshot
newer than `<seq>` and walks back through the intervening records, undoing
each one's changes and roots. Each step checks that the reconstructed digest
equals the record's `state_after`. A missing record, or a chain break,
refuses the rollback and names the gap. Before anything, the live state must
match the newest record's `state_after`. If it does not, something changed
the store outside pkg, and rollback refuses, naming the newest record. The
same walk answers `pkg rollback` on a machine whose newest record is its
first one, so a machine that predates history can undo its first recorded
transaction.

### What it does

One transaction that leaves the system exactly at the target:

- every target entry installed at exactly its digest -- up, down, sideways
  at one N-V-R, or fresh;
- every installed subpackage the target does not name removed;
- the selection roots set to the target's.

This is `upgrade --to` with removal and roots. Builds are found the way
`upgrade --to` finds them: the exact label in the chain's current sets
first, then in the superseded history of the names still missing, every
manifest verified through the configured chain. If any target entry is not
served by any configured repo, the whole rollback is refused before anything
changes, naming each missing build. A rollback that lands halfway is worse
than none. Removal safety is ordinary: pre-flight blockers refuse and
`--force` overrides them, as for `remove`. The plan prints and confirms at
the `destructive` level, since a rollback can remove packages.

The rollback is itself a transaction with its own record (`kind =
"rollback"`, `rollback_to`). Undoing a rollback is another rollback, and
history only ever grows.

### Making it stick

Without pins, the next `pkg upgrade` converges every rolled-back name onto
its repo pin again, reports success, and the rollback is silently gone.
That is worse than a refusal. So by default `pkg rollback` writes
`/etc/pkg/pins.d/rollback-<seq>.toml`, where `<seq>` is the rollback's own
transaction number. It holds one pin per name whose target build differs
from the build the chain currently pins, including names the chain no
longer pins at all. A name the target already agrees with the chain about
needs no pin and gets none.

The sequence number is allocated when the transaction begins: the store lock
is held from begin to commit, so it cannot be taken by anyone else. The pins
file is written inside the transaction, after the payloads are staged and
before the commit, and the same step names it in the record. That ordering
means a committed rollback always has its pins. The opposite case, pins
written and the commit failed or lost, is caught by one rule: a
`rollback-<seq>.toml` is in force unless `<seq>` is newer than the newest
record, or record `<seq>` exists and is not the rollback that names it.
Recovery hands an uncommitted number to the next transaction, so that second
case is real. A file the rule rejects is ignored with a warning by every
reader of the chain, and deleted by the next `pkg pin` or `pkg unpin`. A
file whose record has been pruned stays in force: pruning history must not
unpin anything.

`--transient` writes no pins. The output then says how many names the next
`pkg upgrade` will move forward again. This is for "does the older build fix
my bug?" and is never the default.

A rollback *to* a point before an earlier rollback undoes that one too. Any
pins file whose rollback record is newer than the target is removed as part
of the new rollback, and the output says so. A pin from any other source that
conflicts with the target refuses the rollback, naming the pin.
`pkg unpin` first.

### What rollback is not

On an FHS install, reverting the files does not revert the system. Triggers
have already run, and a service that migrated its on-disk data is not
un-migrated by restoring older binaries. Edited `/etc` files follow the
ordinary config rules: the operator's edits survive, and `.pkgnew` files
appear where a shipped default changed. No scriptlets means nothing
arbitrary is left to un-run. The honest promise is still "best-effort
converge onto that set of packages". Real atomic rollback is what slices and
images are for ([`install.md`](install.md), "Atomicity";
[`atomic-update.md`](atomic-update.md)). The rollback command says this in
its output, once, after the plan.

Rolling back past the transaction that installed `pkg` itself runs an older
`pkg` from then on, and that `pkg` reads the store a newer one wrote. If a
commit was interrupted, the older one recovers it: a `pkg` from before
history reads a plan with `[roots]` as manifests only and deletes the parked
`roots.toml`, leaving every package unrooted. Since plans refuse unknown
fields, a later layout stops an older `pkg`'s recovery with an error instead.
Finish or recover any interrupted transaction with the newer `pkg` before
the downgrade lands.

## Local pins: `/etc/pkg/pins.d`

### Shape

`/etc/pkg/pins.d/*.toml`, read in lexical order:

```toml
# written by pkg rollback --to 47 (transaction #50)
[[pin]]
name = "openssl"
version = "3.5.1"
release = 2
sha256 = { lib = "...", bin = "..." }
origin = "rollback #50"
```

A pin is per **name**, like a repo pin. The chain resolves names and every
subpackage of a name comes from one build. A pin says: this name resolves
to the label `version-release`. `sha256` maps each subpackage whose digest
was known when the pin was taken to that digest. A subpackage with a
recorded digest must match it. One without, wanted later, resolves at the
pinned label from the repo that serves the recorded digests. Digests decide
*which* build of a label, for the same reason the record carries them.

`origin` is free text for people: `rollback #50`, `pkg pin`, or whatever an
operator writes by hand. Unknown keys are an error, as in `pkg-repos.d(5)`.

### Precedence

pins.d is a source at the top of the chain, above every configured repo and
every pin tier, `--provisional` included. It is first-repo-that-pins-wins
with the operator first. `pkg upgrade` leaves a pinned name alone by
ordinary precedence, not by a special case.

- **One name, one pin.** Two pins.d entries for one name, in one file or
  across two, are an error naming both. Silent first-wins in the one place
  the operator writes by hand would make a stray file decide.
- **A pin is not a root.** It decides *which* build if the name is installed.
  It neither installs the name nor keeps it from being removed or swept by
  `autoremove`.
- **A pin outlives the repos.** A name every repo has dropped still resolves
  to its pinned build while some configured repo serves those digests. When
  none does, the pin is reported unservable, the name is held, and the
  pin is not dropped.
- **Explicit commands do not walk past a pin.** `pkg install foo=<nvr>`,
  `pkg upgrade --to` and `pkg rollback` refuse to move a pinned name off its
  pin, naming the pins file, except for rollback pins being undone above.
  `pkg unpin` is the way through. `--force` does not override this: a pin
  is a decision, not a consequence.

### A hold is a pin at the installed build

`pkg pin <name>...` pins each name at the build installed now and writes to
`/etc/pkg/pins.d/local.toml`. That is the whole of "hold". There is no
separate hold state, and `pkg_resolve::Goal::Hold` gets its durable source
from here. `pkg unpin <name>...` removes a name's entry wherever it is and
deletes a file it leaves empty. `pkg unpin --all` removes every entry.
`pkg pin` with no arguments lists every pin, its file, its origin, and how
it compares with the chain.

### Staying loud

A pin is how a machine stops receiving security fixes for a package while
every command reports success. So a pin is never quiet:

- `pkg upgrade` reports each pinned name whose chain build differs as its
  own outcome, `held by pin`, with both labels and the pins file.
- `pkg check-update` lists them the same way. They do not count as
  available updates for the exit status, because applying them takes an
  operator decision, not an upgrade.
- `pkg list` shows `pins.d` as the repo of a pinned name.
- Cross-checking pinned builds against the CVE feed is wanted, and it is a
  reporting change on top of this, not part of it.

## Commands

```
pkg history [--package <name>] [-n <count>]   # newest first
pkg history info <seq>                        # changes, roots, pins, digests
pkg history export <seq> [--output <file>]    # snapshot as a pins file
pkg rollback [--to <seq>] [--transient] [--dry-run] [--force]
pkg pin [<name>...]                           # no names: list pins
pkg unpin <name>... | --all
```

`pkg history` needs no privilege: `history/` is readable like `installed/`,
and the reads go through `open_readonly`. It flags a broken
`state_before`/`state_after` chain where it sits, and flags live state that
differs from the newest record.

## Where each piece lives

| Piece | Component |
|---|---|
| Record, snapshot, sequence, recovery, prune, read API | pkg-state |
| Roots edit and context inside apply, the `pkg.log` append and backfill | pkg-install |
| `history`, `rollback`, `pin`, `unpin`; pins.d in the chain; retention config; outcomes | pkg-cli |
| `kind = "compose"`, compose epoch, no identity fields | compose-fhs (and any composer) |

pkg-state stays deciding-free. It records what was installed and serves it
back. Choosing to go back is pkg-cli's call, and applying it goes through the
same pkg-install plan/apply path as any other transaction.
