# CA trust store (TLS)

How the system X.509 CA trust store is produced, shipped, and consumed --
the anchors that built TLS clients (curl, git, openssl, gnutls, language
runtimes) use to verify HTTPS peers.

This is **not** [`trust.md`](trust.md). That doc covers package-signing
trust: Ed25519 per-package signatures and TUF repo metadata -- how we
trust *our own* artifacts. This doc covers the web-PKI trust store -- how
the installed system trusts *the outside world's* TLS certificates. Two
unrelated trust domains that share a confusing word.

## Principle: shipped assets never live in /etc

`ca-certificates` as shipped by most distributions conflates three things
a stateless system must keep separate:

- **vendor trust data** -- the Mozilla CA set. Immutable, replaced by
  image update, never admin-edited.
- **local administrator deltas** -- a CA an operator adds or removes.
  Empty on a factory system.
- **the generated consumable store** -- the concatenated bundle and
  hashed directory TLS libraries actually read. Pure machine state,
  regenerated, never shipped.

Dumping a vendor bundle into `/etc/ssl/certs` makes vendor payload look
like local config: it breaks "factory reset == empty /etc", and an image
update cannot replace it without clobbering operator edits. So the three
roles get three locations, by purpose:

| Path | Role | Lifecycle |
|---|---|---|
| `/usr/share/ca-certs/trusted/`     | vendor anchors (server-auth CAs) | shipped, immutable, image-replaceable |
| `/usr/share/ca-certs/distrusted/`  | vendor distrust set (NSS NOT_TRUSTED) | shipped, immutable |
| `/etc/ca-certs/trusted/`           | local admin additions | empty by default |
| `/etc/ca-certs/distrusted/`        | local admin removals | empty by default |
| `/var/lib/ca-trust/live/`          | generated store (bundle + hashed dir) | machine state, regenerated, never shipped |

`/etc` holds at most operator deltas plus compatibility symlinks that
another component's compiled-in paths require -- structural pointers,
never certificate bytes. Two sets exist, for OpenSSL and for p11-kit:

```
/etc/ssl/certs    -> /var/lib/ca-trust/live/certs       (hashed dir)
/etc/ssl/cert.pem -> /var/lib/ca-trust/live/ca-roots.pem (bundle)
```

The bytes live in `/usr` (anchors) and `/var` (generated store). No
certificate ships into `/etc`.

### p11-kit compat symlinks

p11-kit-trust scans a fixed list of source directories compiled in at
build time (`-Dtrust_paths=`), and within each it recognizes exactly two
subdirectory names: `anchors/` and `blocklist/` (`trust/token.c`). Only
files under those names get `P11_PARSE_FLAG_ANCHOR` / `_BLOCKLIST`; a cert
anywhere else in the tree is parsed as an ordinary certificate with no
trust flags, and `--filter=ca-anchors` then yields nothing.

The layout above is ours and does not change to suit p11-kit. Instead
`ca-certs` ships a symlink pair per source root, mapping p11-kit's
vocabulary onto ours:

```
/usr/share/pki/ca-trust-source/anchors   -> ../../ca-certs/trusted
/usr/share/pki/ca-trust-source/blocklist -> ../../ca-certs/distrusted
/etc/pki/ca-trust/source/anchors         -> ../../../ca-certs/trusted
/etc/pki/ca-trust/source/blocklist       -> ../../../ca-certs/distrusted
```

The targets are relative so the whole set relocates correctly under a
staged `--root` tree. The `/etc` pair carries no certificate bytes -- it
is the same structural-pointer carve-out as the OpenSSL symlinks.

This is what makes the trust store work **as root**. p11-kit ignores user
configuration entirely when `getuid() == 0` (`p11-kit/conf.c`: `skipping
user config in program running as root`), so a tool cannot redirect the
trust module by writing `$XDG_CONFIG_HOME/pkcs11/modules/*.module` in a
root process -- the only redirect left is p11-kit's own compiled defaults.
Making those defaults resolve to our anchors is therefore a packaging
obligation, not something the generator can paper over at runtime.

## Pipeline

```
pinned certdata.txt
  -> [splitter, build-time]      per-CA PEM anchors
  -> ship to /usr/share/ca-certs/{trusted,distrusted}
     + p11-kit compat symlinks into the compiled trust_paths
  -> [generator, runtime/compose] p11-kit trust extract -> /var/lib/ca-trust
  -> consumers (openssl via /etc/ssl symlinks; gnutls/p11-kit direct)
```

### 1. Source: pinned Mozilla certdata.txt

The only authoritative root list is Mozilla's NSS `certdata.txt` (a custom
NSS object format, not PEM). Everything downstream is a repack. We pin it
by `sha256` at a specific NSS release tag (TOFU once, same handling as the
sqlite source). We do *not* trust a third party's prebuilt bundle
(curl.se, Arch's mozilla bundle) -- that trusts a repacker instead of
Mozilla, against the cryptographic-not-procedural posture. Version bumps
flow through the normal upstream-watcher path keyed on the NSS release.

Initial pin (verified 2026-06-09):

```
NSS release      NSS_3_119_RTM
CA bundle ver    2.82   (NSS_BUILTINS_LIBRARY_VERSION in nssckbi.h)
file             lib/ckfw/builtins/certdata.txt
size             1436579 bytes
sha256           a903b3cd05231e39332515ef7ebe37e697262f39515a52015c23c62805b73cd0
```

Provenance: the `certdata.txt` hash above was fetched from the upstream
NSS tree at the `NSS_3_119_RTM` tag and is byte-identical to Debian
ca-certificates' bundle-2.82 copy (changelog 20260223) -- dual-source
agreement, Mozilla-authoritative. The enclosing release tarball
`nss-3.119.tar.gz` has Mozilla-published sha256
`e8412db6c9d6f531e8adfe8a122ec33a8fae920681ff47231a1349bdd399f0e9`, so the
pin can anchor either to the extracted file (1.4 MB) or the canonical
release tarball. 3.119 is simultaneously the newest released NSS and the
bundle Debian ships -- latest and parity coincide, no freshness tradeoff.

### 2. Splitter (build-time only)

Splits `certdata.txt` into one PEM file per CA. Runs **only inside the
ca-certs package build** -- the installed system never re-splits, it
receives pre-split anchors as signed package updates. Because it is
build-time, it is outside the runtime no-Python closure.

Semantics (the correct subset of the historical certdata2pem behavior):

- **Trust gate: server-auth only.** Emit a cert to `trusted/` iff its
  `CKO_NSS_TRUST` object has `CKA_TRUST_SERVER_AUTH ==
  CKT_NSS_TRUSTED_DELEGATOR`. Do not include email-protection-only roots
  (the 2009 Debian/Clear script's `OR email-protection` over-includes
  S/MIME roots Mozilla does not trust for TLS).
- **Emit the distrust set.** A cert with `CKA_TRUST_SERVER_AUTH ==
  CKT_NSS_NOT_TRUSTED` goes to `distrusted/`. Most distros drop these
  (handle distrust by omission); we keep them so the generator can feed
  p11-kit an explicit blocklist -- which actively rejects a killed
  intermediate still reachable via a cross-signed path, rather than merely
  not-including it.
- **Deterministic naming.** Name files `<sha256-of-DER>.crt`, emit in
  sorted order, fixed 64-column wrap, no timestamps. The shipped
  `/usr/share/ca-certs/**` tree is then byte-stable across rebuilds (a
  reproducibility-gate artifact). This drops the historical
  locale-dependent label-munging and its duplicate-rename kludge.

**No expiry check.** The historical script's `cryptography`-based expiry
warning is dropped: it is non-fatal (emits the cert anyway, so removing it
changes no output bytes and no trust decision), it cannot catch the case
that matters (a root that expires on the running system, months after a
static build), and it is the sole reason `python3-cryptography` was
pulled in. Expiry awareness belongs in two better places: pin-age alerting
in upstream-watcher, and an `openssl x509 -checkend` / `-noout` lint over
the emitted anchors in CI (no Python, and doubles as a round-trip test of
the octal decoder).

**Implementation language: build-time Python (decided).** The splitter is
Debian's current `certdata2pem.py` (GPL-2.0, public; trust gate already
server-auth-only) with the expiry check stripped -> pure stdlib, zero extra
build leaf. ARCHITECTURE.md's "no gratuitous Python in recipes -- only when
the package relates to Python packaging" rule would steer this toward the
[`pkg-lua`](../components/pkg-lua.md) escape (the build-time-edge-case
mechanism) or a standalone Rust tool. The maintainer has deliberately
chosen the Python splitter here instead, as a build-time-only,
never-shipped carve-out: it is the single maintained certdata converter,
upstream-tracked, and reusing it avoids re-implementing NSS-format parsing
we would then own. This is a recorded, approved exception to the
gratuitous-Python guidance, not drift.

### 3. Anchors shipped

The splitter output is staged to `/usr/share/ca-certs/{trusted,distrusted}`
as ordinary package payload. No install-time code.

Alongside it, `ca-certs` ships the four p11-kit compat symlinks and the two
empty operator directories `/etc/ca-certs/{trusted,distrusted}`. The
operator directories must exist, not merely be documented: a cert dropped
into a directory no compat symlink points at is silently ignored by
`trust extract`, which is the failure mode this layer exists to prevent.

### 4. Generator (runtime and compose)

Consolidates the per-CA anchors into the consumable store. This stage runs
on the installed system / staged tree, so it is inside the no-Python
runtime closure. **We do not write the trust logic** -- p11-kit (already
shipped) does it via `trust extract`. The trust-format emission is
security-sensitive and battle-tested in p11-kit; hand-rolling it would be
the wrong risk. The only new code is a thin compiled orchestrator.

Outputs (one `trust extract` call each), sourced from the union of
`/usr/share/ca-certs` and `/etc/ca-certs`:

| Output (in `/var/lib/ca-trust/live/`) | Invocation | Consumers |
|---|---|---|
| `ca-roots.pem` | `--filter=ca-anchors --purpose=server-auth --format=pem-bundle` | curl `--cacert`, `SSL_CERT_FILE`, git, language runtimes |
| `certs/` (hash links) | `--filter=ca-anchors --purpose=server-auth --format=pem-directory-hash` | OpenSSL `SSL_CERT_DIR` (`<hash>.0` lookup) |
| `openssl/` (aux-trust) | `--filter=trust-policy --format=openssl-directory` | OpenSSL consumers that must honor distrust (reject extensions) |

`--filter=trust-policy` is what folds the `distrusted/` anchors in as real
blocklist/reject entries. gnutls and other p11-kit-native consumers read
the trust module directly and honor the blocklist with no extract at all.

**The orchestrator** is a small compiled binary, `ca-trust`, with subcommand
`generate` (and `check`). It contains zero trust logic: it runs the extract
calls into a staging directory, fsyncs, and **atomically** repoints the
`live` symlink (`/var/lib/ca-trust/store-<id>/` staged, then `rename(2)`
the `live` symlink onto it). Atomicity is non-negotiable -- `ca-roots.pem`
is read on every TLS handshake; a torn write is a spurious validation
failure. The atomic-swap discipline (stage + fsync + rename) is why this is
compiled (Rust), matching the workspace's atomic-write convention; it is
not a job for a script. `generate` is idempotent: an unchanged source set
yields byte-identical output and skips the swap.

**How p11-kit gets pointed at the sources** depends on privilege and on
`--root`, because p11-kit's own redirect mechanisms are not uniformly
available:

| Case | Redirect |
|---|---|
| root, live (`--root=/`) | none needed -- the compat symlinks make p11-kit's compiled defaults resolve to our anchors |
| root, `--root DIR` | refused -- binding the staged dirs over the host's let the compat symlinks resolve to the host's anchors |
| non-root, `--root DIR` | transient `$XDG_CONFIG_HOME/pkcs11/modules/p11-kit-trust.module` with an explicit `paths=` |
| non-root, live | refused -- the live store cannot be built unprivileged |

The user-config row is unavailable as root by construction (see the
compat-symlink section), which is precisely why the root rows depend on
the shipped symlinks rather than on anything `ca-trust` writes.

### 5. Invocation -- the fixed trigger ruleset, not a scriptlet

Install-time effects are pure-declarative; there are no package scriptlets
(see [`install.md`](install.md), ARCHITECTURE.md). Trust regeneration is a
system-wide cache regen -- exactly the [`trigger ruleset`](triggers.md)'s
job, and it is already listed there. Packages do not author the trigger;
they just drop anchors under `/usr/share/ca-certs/` and the system-owned
rule fires.

This deliberately does **not** use the pkg-install lua escape. That escape
is for genuinely package-specific post-actions the fixed ruleset excludes;
trust is not package-specific, so it belongs in the fixed ruleset.

Execution model follows triggers.md: **online** (FHS install) runs
`ca-trust generate` after the transaction commits; **prebaked** (slice /
OCI / disk image) runs it during composition against the staged tree, so
the store is part of the reproducible artifact with no first-boot
generation. Trigger commands run in the standard trigger sandbox (userns +
landlock + seccomp); `ca-trust`'s declared footprint is read
`/usr/share/ca-certs` + `/etc/ca-certs`, write only `/var/lib/ca-trust`.

The administrator-edit path is separate: editing `/etc/ca-certs/` is not a
package transaction, so the trigger does not fire. The operator runs
`ca-trust generate` directly. This is the decisive reason `ca-trust` is a
standalone binary (not only a host-binding inside some other tool): one
binary serves both the trigger and the operator.

### 6. Consumers

- **OpenSSL** is compiled `--openssldir=/etc/ssl`; it reads
  `/etc/ssl/certs/` (`SSL_CERT_DIR`) and `/etc/ssl/cert.pem`
  (`SSL_CERT_FILE`). Those are the compat symlinks into `/var`. `openssl.cnf`
  legitimately stays in `/etc/ssl` (it is config).
- **gnutls** routes trust through p11-kit (`pkcs11:`), reading the anchors
  and blocklist directly.
- **curl, git, language runtimes** use `ca-roots.pem` via `SSL_CERT_FILE`
  or their compiled default.
- **The Ur Project's own Rust clients** (`pkg`, designer, the dispatcher,
  the watchers -- everything built on ureq) read `/etc/ssl/cert.pem`, or
  `SSL_CERT_FILE` when set, through the `system-tls` crate
  (`docs/components/system-tls.md`). The workspace builds ureq without its
  `tls` feature, so no compiled-in root set (webpki-roots) is in the
  dependency graph at all: an agent built without the `system-tls`
  connector cannot make an https request, rather than silently trusting a
  copy of Mozilla's list frozen at whatever crate version the lock held.
  A distrust in `/etc/ca-certs/distrusted` or an upstream removal reaches
  these clients when ca-trust regenerates the store, with no rebuild; a
  running daemon picks up the new store on its next connection.

## OpenSSL recipe change (resolves the /etc/ssl/certs collision)

The openssl recipe currently ships `/etc/ssl/certs` as a **real
directory** under its openssldir, which collides with the trust store's
claim on that path (the symptom recorded in PATH-TO-200: stage0's
ca-certificates lays the path as a symlink, our openssl as a real dir, and
the overlay refuses). Under this design `/etc/ssl/certs` is owned by the
trust tooling as a symlink into `/var`. The openssl recipe must stop
materializing a real `certs/` subdirectory; it keeps `--openssldir=/etc/ssl`
for `openssl.cnf` only. Recipe change via the designer (candidate_submit),
not a direct edit.

## Reproducibility

- **Splitter output** (`/usr/share/ca-certs/**`) is shipped payload and a
  reproducibility-gate artifact: deterministic naming and ordering make it
  byte-stable.
- **Generator output** in `/var` on a mutable system is machine state, not
  gated. But when **prebaked** into an immutable image it becomes part of
  the image -- then it is gated: pin `SOURCE_DATE_EPOCH` and verify
  `trust extract`'s ordering and hash-link names are byte-stable in the
  compose repro check.

## Scheduling

ca-certs has no hard consumer in the bootstrap build closure -- the
autobuilder fetches with the build host's trust store; the runtime trust
store is a compose/runtime concern. It lands when composition first needs
outbound HTTPS inside a built system, not as a build-wave blocker.

## Cross-component follow-ups

These touch other lanes / shared files and are recorded here, not actioned
in this doc:

- **triggers.md / install.md ruleset.** DONE 2026-08-15. The entry was the
  Fedora placeholder `/etc/pki/ca-trust/source/** -> update-ca-trust`;
  it is now `/usr/share/ca-certs/** -> ca-trust generate`, with the
  sandbox footprint this doc specifies (read `/usr/share/ca-certs` +
  `/etc/ca-certs`, write only `/var/lib/ca-trust`). Rule renamed
  `update-ca-trust` -> `ca-trust-generate`. Surfaced by a `pkg triggers
  run` on the VM reporting it permanently skipped, since no
  `/usr/bin/update-ca-trust` exists to run.
- **p11-kit recipe.** Resolved without a p11-kit change. It stays built
  with `trust_paths=/etc/pki/ca-trust/source:/usr/share/pki/ca-trust-source`;
  `ca-certs` reaches those paths with the compat symlinks above. Rebuilding
  p11-kit against `/usr/share/ca-certs:/etc/ca-certs` was considered and
  rejected: it would still need the `anchors`/`blocklist` subdirectory
  names (so it does not avoid a rename), and it moves a compiled-in
  constant that `ca-trust` also hardcodes, splitting one fact across two
  repos. Still open: verify `/usr/bin/trust` lands in the package file
  list -- the entire runtime story depends on it.
- **openssl recipe.** Stop shipping a real `/etc/ssl/certs` (above). Via
  the designer.
- **ca-certs recipe.** New: pinned certdata source, the splitter
  (language per the open decision), install anchors to
  `/usr/share/ca-certs/{trusted,distrusted}`, plus the p11-kit compat
  symlinks and the empty operator directories. Via the designer.
- **`ca-trust` helper.** New Rust project in its **own repo** (outside this
  workspace), released as a tarball and packaged through its own recipe --
  the same path as any upstream. Needed on any system that regenerates
  trust (alongside the ca-certs data package and p11-kit).

## Decisions

- **Source pin:** Mozilla NSS `certdata.txt`, `NSS_3_119_RTM`, CA bundle
  2.82, sha256 `a903b3cd05231e39332515ef7ebe37e697262f39515a52015c23c62805b73cd0`.
  See stage 1.
- **Splitter:** build-time Debian `certdata2pem.py`, patched (expiry check
  stripped, deterministic naming). See stage 2.
- **Generator:** p11-kit `trust extract` driven by the compiled `ca-trust`
  Rust helper, run on the deployed system (online) or during composition
  (prebaked). See stage 4.
- **p11-kit reach:** compat symlinks from `ca-certs`, not a rebuilt
  `trust_paths`. Our layout stays canonical; p11-kit stays stock. See the
  compat-symlink section.
- **No compiled-in root store anywhere in the workspace.** Every TLS client
  the project writes trusts the generated store and nothing else. A
  vendored root list goes stale the day after its crate release and
  ignores the operator's distrust set; found 2026-10-23 when `pkg` in
  container-base still trusted three eMudhra roots NSS 3.132 had removed.
  Consumers of other upstreams that bundle roots (node's `--use-bundled-ca`
  copy, for one) are built to default to the system store instead.
- **`ca-trust` lives outside the Ur Project workspace, in its own repo.** It
  is shipped *content*, not build *tooling*: a binary that runs on deployed
  systems, packaged through a recipe like any other upstream. We are its
  author, which makes the Ur Project its upstream -- not a reason to host it in
  the build-tooling workspace. Precedent: ClearLinux's `clrtrust` is its
  own project that Clear merely packages. Its own repo gives it independent
  versioning, its own audit/CI as a security-sensitive shipped artifact,
  and keeps it out of the workspace's `cargo build --workspace` closure and
  signature surface.

## Open

- ~~Compat symlinks escape a `--root` bind (root + `--root` only).~~
  Closed 2026-10-01 by refusing root with `--root` (ca-trust 318072a). The
  bind made the staged `anchors` symlink resolve to the host's
  `/usr/share/ca-certs/trusted`. Compose was never affected: since
  2026-07-31 prebake and `pkg install --root` run the trigger with the
  staged tree presented as `/`, so ca-trust takes the root-live row and the
  links resolve inside the tree.

Otherwise design settled; remaining work is the cross-component follow-ups
above (recipes via the designer, the triggers.md ruleset RFC, and the
`ca-trust` repo).
