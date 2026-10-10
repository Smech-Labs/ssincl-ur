# Offline (air-gapped) updates

A machine with no route to a repository still has to be updatable. This note
specifies how: a three-leg round trip between the air-gapped system and a
connected one, carried on removable media, using the `.pkgtar` bundle format
([`format.md`](format.md)) and nothing else.

The commands are `pkg offline export-pins`, `pkg offline bundle-create` and
`pkg offline upgrade`. They live under one noun because they are one workflow;
`pkg bundle create` / `pkg bundle install` remain the general-purpose closure
transfer and are untouched by this.

## Why the existing primitives are not enough

`pkg bundle create --closure <spec>...` already produces a self-verifying
bundle, and `pkg bundle install` already installs one onto a system. What they
cannot do is *update a specific system*, because neither end knows what that
system has.

Building a bundle from a guessed closure fails in a way worth naming, because
it is the failure this design exists to avoid. `pkg bundle install` installs
what the bundle names; it does not converge what the system already runs, and
nothing in it can, since the bundle was assembled without knowing. Reaching for
`pkg upgrade` afterwards does not rescue it either: upgrade converges every
installed package onto the artifact its chain pins, and against a hand-carried
bundle that pins only the packages someone guessed at, every other installed
package is **held** and reported -- hundreds of them, indistinguishable in the
output from a package that genuinely lost its pin.

So the connected side has to be told what the air-gapped side already has. That
is the pins file, and everything else follows from it.

## The round trip

```
  (A) air-gapped                          (C) connected
  ---------------                         --------------
  pkg offline export-pins
      -> airgap-1.pins.toml
                          --- media --->
                                          pkg offline bundle-create
                                              --pins airgap-1.pins.toml
                                              -> airgap-1.pkgtar
                          <--- media ---
  pkg offline upgrade airgap-1.pkgtar
      --trust-key <hex>
```

The hostname in each file name is operator convenience. It is never parsed,
never compared, and nothing refuses to proceed on a mismatch: a bundle is
applied because its contents verify, not because its file name matches.

C needs no state of its own beyond a repository chain, and A needs no
configuration beyond a trust key. Neither end holds a session; the pins file and
the bundle are the whole protocol.

## The pins file

One entry per installed `(name, subpkg)`, read straight from pkg-state, sorted
so two exports of an unchanged system produce identical bytes:

```toml
schema   = 1
hostname = "airgap-1"
generated = "2026-08-09T14:03:11Z"
arch     = "x86_64"
repos    = ["Common", "Base"]
trust_keys = ["543df494...", "9c8084eb..."]

[[installed]]
name    = "coreutils"
subpkg  = "bin"
version = "9.11"
release = 3
sha256  = "9f2c..."
```

**`sha256` is load-bearing, not documentation.** Convergence in the Ur Project is
identity against the pinned artifact's payload digest, never a version
comparison ([`repo.md`](repo.md), and the doc comment on `pkg upgrade`). Two
repos publish the same N-V-R built against different buildroots; a rebuild at an
unchanged N-V-R ships different bytes. A delta computed by comparing N-V-Rs
alone would silently skip both. The digest is what makes the delta agree with
what `pkg upgrade` would have done online.

`repos` is advisory. C compares it against its own chain and warns on a
mismatch, because a bundle built from a chain A does not follow is a real
operator mistake worth naming -- but it is a warning, not a refusal: which repos
C configures is C's business, and the resulting bundle is still internally
consistent.

`generated` is informational and never compared. Nothing in this flow gates on a
clock; an air-gapped machine's clock is exactly the thing not to trust. An
export stamps it from `SOURCE_DATE_EPOCH` when that is set and from the wall
clock otherwise, so byte-identical re-exports need the variable pinned. A
composed pins file (images.md, "`pins`") is a build artifact and never reads
the clock: `SOURCE_DATE_EPOCH` when set, the epoch otherwise, as for the SBOM
beside it.

`trust_keys` is the distinct set of keys that signed what the system runs -- one
per repo in practice. It is advisory here for a reason given under "Trust"
below: this file crosses the same untrusted media as the bundle, so a field that
*conferred* trust would be attacker-controlled. What the copy buys is a
prediction on the connected side.

The file is unsigned and carries nothing secret in the cryptographic sense --
but it *is* a complete inventory of what a system runs, which is a disclosure an
operator should make deliberately. It is written where the operator asks and
nowhere else.

## Computing the delta

C resolves against its own chain, exactly as an online `pkg upgrade` on A would:

1. Converge each installed `(name, subpkg)` the pins file lists onto what the
   chain pins for it -- one goal per entry, mirroring `pkg upgrade` exactly. A
   name no repo in the chain pins is **held** and reported by name, never
   guessed at, matching what `pkg upgrade` does with the same situation.
2. Resolve the closure. Because there is no installed state to resolve against,
   the closure is complete: a dependency A has never seen arrives as an ordinary
   member rather than having to be inferred. This is also why C never needs to
   reconstruct A's manifests, and never pays for a full-history index.
3. Ship a name when any of its resolved subpkgs is absent from the pins file or
   differs in **payload digest** or in **`(version, release)`**.

### Goals are per installed subpkg, not per name

Step 1 is deliberately entry-by-entry. Expanding each installed *name* to the
subpkg set the chain carries for it looks like the more general thing to do, and
is wrong: `coreutils` carries `dev`, `doc`, `man`, `lang`, `debug` and `source`
beside `bin` and `lib`, and a running system that never asked for those does not
have them. On the dogfood VM that turned 211 installed subpkgs into 2166 goals
and a 1.9 GiB bundle -- nine tenths of it artifacts the receiving side would
refuse to install anyway, since `pkg upgrade` never installs a fresh subpkg.

### The delta test is the digest and the label

Step 3 ships a name when a subpkg's payload digest differs **or** its
`(version, release)` does. The label half is the same rule `pkg upgrade`
converges by ([`pkg-resolve.md`](../components/pkg-resolve.md)): a goal is
satisfied only on digest and label, and a pin that moved a package to an
N-V-R whose bytes reproduced exactly is a same-digest upgrade pair --
metadata work, no payload work. The installed manifest is the record the next
resolution matches a `=<version>` require against, so a label left behind
strands a sibling that moved.

The bundle ships such a name like any other, payloads included, even though
they are the bytes A already has. The bundle stays a self-contained one-repo
chain that verifies on its own, and A's resolver, seeing the same digest under
a new label, rewrites the label without extracting anything.

This replaced a digest-only test, written when convergence still elided a
same-digest goal: it skipped `ncurses` 6.6-19 -> 6.6-20 (byte-identical), wrote
no bundle, and left A offered an update the air gap could never deliver. The
self-renewing delta that test guarded against is gone with the elision: once
applied, the bundle has moved A's labels, and the next round trip is empty.

### The delta is name-granular, and must be

Step 3 decides per *name*, then ships every resolved subpkg of that name, even
the ones whose bytes did not change.

This is not conservatism. A pin names a package name, and every subpkg of that
name rides that one pointer; A derives the bundle's pin map from the bundle's
own contents. Ship `coreutils/bin` alone because only it changed, and the
bundle's pin for `coreutils` names a build carrying `bin` and nothing else --
whereupon `pkg offline upgrade` correctly concludes that `coreutils/lib` is a
subpkg the pinned build sheds, and removes it. Name-granularity is what keeps
the derived pin map honest.

An empty delta writes no bundle at all. "A is already current against this
chain" is an outcome, and producing a file that does nothing is a worse way to
say it.

## Applying the bundle

A reads the bundle, verifies it, and treats its contents as a one-repo chain
whose pins are derived from what it carries. Then it converges, using the same
planner, the same confirmation gate and the same trigger handling as an online
`pkg upgrade`.

Two rules distinguish it from an online upgrade, both consequences of the bundle
being a delta:

- **A name the bundle does not carry is untouched, not held.** Absence from a
  delta means "unchanged". Reporting those as held would restate the exact
  failure this design exists to avoid.
- **A name the bundle carries but A has not installed is not a goal.** It is
  there because something converging onto it requires it, and it arrives as a
  dependency. `pkg upgrade` never installs a fresh name, and neither does this.

A subpkg the pinned build no longer carries is removed, as online. That is safe
here only because of the name-granularity rule above.

### Trust

Every manifest in the bundle must verify under an Ed25519 key the system
already trusts, before anything is planned.

Online, transport trust comes from TUF: the client holds a root, refreshes, and
every manifest arrives through a verified chain. A bundle on removable media has
none of that. `root.json` deliberately does not travel inside a `.pkgtar` -- a
bundle that carried its own trust anchor would verify against itself, which is
not verification -- so pkg-tar checks structure, digests and sizes, and stops
there ([`pkg-tar.md`](../components/pkg-tar.md)). The TUF metadata inside is
written and signed when the bundle is, over the bundle's own contents
([`format.md`](format.md)): it says what the bundle carries, which is what a
receiving repository reads as its current set, and nothing about whether to
trust it.

That leaves the per-manifest signature as the only trust left on this path. It
does *not* follow that an operator must supply the key.

**The anchors come from the system's own installed state, one name at a
time.** Every installed manifest records the key that signed it, and in
practice that is one key per repo in the chain. A system therefore already
holds the anchors for the software it is running, and `pkg offline upgrade`
reads them straight out of pkg-state, together with the names each key signs.
A key is trusted for those names and no others. Online, name ownership keeps a
low-priority repo from replacing glibc from Base, and a bundle must not be a
way around it: Common's key signing a glibc is refused even though Common's key
is trusted for Common's own packages. An attacker who can rewrite media still
cannot sign.

A name the system has never had -- a split-out subpackage, a new dependency --
is accepted from a key that, in the same bundle, also signs names it is trusted
for here: it arrived from the same repo as packages this machine already takes
from that key. So the normal air-gapped update needs no flag and no
configuration at all.

**What still stops and asks** is the case that genuinely is a new decision: a
rotated signing key, a repo the system has never installed from, a key crossing
into names another key owns here, or a first bundle onto a machine with nothing
installed and so nothing to learn from. `--trust-key` and `--trust-key-file`
name those; a key named this way is trusted for every name, for that run. Trust stays a decision visible at the point it is
made -- the same shape `pkg compose` and `composition.toml` use.

**Why the pins file does not carry the answer.** The obvious shortcut is for
`export-pins` to write its key set and `upgrade` to read it back. It cannot: the
pins file makes the same round trip through the same untrusted media as the
bundle, so an attacker rewrites the key list and re-signs the bundle to match,
and the check passes. Re-deriving from local state costs nothing and is immune.

The file records the set anyway, for the connected side. `bundle-create` warns
when it is about to bundle a manifest signed by a key the air-gapped system has
never installed from -- the bundle will be refused on arrival, and saying so
here is the last point where a rotated key can still be handed over
deliberately, rather than after the media has been walked across. A warning,
never a refusal: the copy is untrusted, so it is evidence about what will
happen, not a trust decision.

`--no-verify` exists for lab use, discards even the state-derived keys, warns on
stderr, and is the only way to skip this. What it installs still records its
signing key, so that key becomes trusted afterwards for the names it installed
-- and, by the rule above, for nothing else.

### What a full TUF chain would take

Verifying the bundle's own metadata against a `root.json` the system holds
out-of-band would be strictly stronger -- it is bit-for-bit the online
guarantee, and `pkg_tuf::verify_chain` plus `verify_target` already implement it
offline. It is not done, for a structural reason: a `.pkgtar` carries exactly
one TUF snapshot, while a delta legitimately spans the whole chain (a system
running Base + Common gets manifests from both). Binding every manifest to
targets.json would mean the bundle carrying per-repo metadata, which is a
`.pkgtar` format change. Worth doing when the format next moves; the
state-derived anchors are what make it unnecessary for the flow to work today.

## What this deliberately does not do

- **No blob-level deduplication against A's store.** The pins file carries
  digests, so C *could* omit a blob A already holds under a different N-V-R.
  Doing so would mean shipping a bundle whose manifests reference bytes it does
  not contain, breaking the self-containment invariant that makes a `.pkgtar`
  verifiable standalone. The saving is a package that changed N-V-R while
  reproducing byte-identically, which is rare enough not to be worth the format
  change.
- **No incremental repository on A.** The bundle is consumed in memory and
  nothing is left behind, so A accumulates no superseded N-V-Rs and never drifts
  into a pointerless repository holding several builds of one name. `pkg bundle
  install` behaves the same way. An operator who wants a persistent offline
  repository has one for free: the layout inside a `.pkgtar` *is* the repository
  layout ([`format.md`](format.md)), so unpacking the tar into a directory
  produces a repository, and the client never writes one.
- **No downgrade protection beyond the pointer discipline.** If C's chain pins
  something older than what A runs, A converges onto it, because that is what a
  pin means everywhere else in this system ([`downgrades.md`](downgrades.md)).
  Replaying an old bundle at A therefore rolls A back. Bundles are operator-held
  artifacts on operator-held media; the boundary that stops a replay is the same
  physical one that carries them.
