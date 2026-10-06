% PKG-REPO(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-repo - add, remove, enable, disable and list configured repositories

# SYNOPSIS

`pkg repo list` [`--all`] [`--trust`]

`pkg repo add` *base-url* [`--name` *n*] [`--fingerprint` *sha256*]
[`--priority` *n*] [`--consumes` *repo*]... [`--disabled`] [`--dry-run`]

`pkg repo remove` *name* [`--keep-anchor`] [`--force`]

`pkg repo enable` *name* [`--force`]

`pkg repo disable` *name* [`--force`]

# DESCRIPTION

Manages the drop-in files under `/etc/pkg/repos.d` and the trust anchors beside
them. See pkg-repos.d(5) for the file format and pkg-chain(7) for how the
resulting order is computed.

Hand-writing a drop-in means knowing the repository's name, inventing a
priority, picking a path for the trust anchor, and fetching that anchor by
hand. `pkg repo` does all four from the base URL alone, and refuses to do the
one part that cannot be automated: authenticating the anchor.

`rm` and `delete` are aliases for `remove`.

# pkg repo list

Prints the configured chain in precedence order, highest first: name, priority,
enabled, the URL or path it points at, and any configured consume edges.

    NAME     PRI  ENABLED  SOURCE
    Common    20  yes      http://repo.example:8082/Common
                           consumes Base
    Base      10  yes      http://repo.example:8082/Base

    Config order. Runtime order can differ: a repo's own attested consumes
    edge outranks this.

This view is deliberately offline. It shows what *repos.d* describes, and says
so; the runtime order can differ because attested edges fetched from the
repositories themselves outrank the configuration.

`--all`
:   Include repositories whose drop-in sets `enabled = false`. Without it, a
    count of hidden disabled repositories is printed.

`--trust`
:   Also show, for each repository, what this machine trusts: the anchor file's
    root version and sha256, the newest root version this machine has recorded,
    and the repository's current root, walked from the anchor over the network,
    with its version and sha256. Compare that sha256 with the fingerprint the
    project publishes. This is the one form of `list` that uses the network.

This is also the cheapest way to validate the whole directory: a dangling edge,
a cycle, a duplicate name, a missing `tuf_root`, or an unknown key fails here,
naming the file.

# pkg repo add

Derives everything it can from the base URL and verifies before writing
anything:

1. `Name` is the last path segment of the base URL, overridable with `--name`.
   A URL with no segment, a segment that is not a safe filename component, or a
   name already configured is refused.

2. `Anchor` is the repository's newest root: *1.root.json* is fetched and the
   chain walked to the newest version, each hop exactly one version newer and
   signed by the root before it. The newest root is pinned. These checks prove
   consistency, never identity.

3. **The anchor is checked against the live repository** by building a TUF
   client on it and running a full refresh: timestamp, then snapshot, then
   targets. An anchor that does not verify the repository's own metadata chain
   is refused before you are asked anything, so a confirmation is never spent
   on a repository that could not work anyway.

4. `consumes` is taken from the repository's own attested edge, filtered to
   repositories actually configured on this machine -- writing an edge to an
   absent repository would make every later `pkg` command fail. `--consumes`
   overrides and is validated the same way.

5. `priority` defaults to the highest configured priority plus 10, so a
   repository added later sits above the ones already present.

6. **Confirmation, then write.** The drop-in
   (*\<priority>-\<lowercase-name>.toml*) and the anchor
   (*\<lowercase-name>.root.json*, one directory above *repos.d*) are written
   atomically, only after the operator confirms.

## The trust problem

**The trust anchor cannot be authenticated by fetching it.** The bytes arrive
from the very server they would authenticate; these base URLs are routinely
plain HTTP, so a machine-in-the-middle hands back its own root and every later
check verifies happily against it.

`--fingerprint` *SHA256*
:   **The authenticated path.** Supply a root's sha256 from a channel
    independent of this fetch. It may match any root in the walked chain:
    matching version k authenticates k, and each later version is signed by the
    one before it, so a fingerprint published for one root keeps working after
    the next rotation. A mismatch is a hard refusal that writes nothing. No
    prompt -- the comparison already happened. This is also how a script, a
    `--json` run, or CI adds a repository non-interactively.

(no fingerprint)
:   **Trust on first use, and it says so.** The anchor's sha256, key ids,
    threshold, roles and expiry are printed under an explicit warning, and an
    interactive `y/N` is required. `--yes does not bypass this.` A script
    pinning whatever the network returned is exactly the failure mode this
    guards against.

`--dry-run`
:   Run every check and print what would be written, including the anchor's
    sha256, without writing anything. This is how to obtain the fingerprint to
    compare out-of-band.

Other options:

`--name` *NAME*
:   Repository name, overriding the last path segment of the URL. Must be a
    safe filename component: ASCII letters, digits, dash, underscore, dot.

`--priority` *N*
:   Chain priority. Higher sorts earlier among repositories no consume edge
    relates.

`--consumes` *REPO*
:   Repositories this one sits on top of, overriding the edge the repository
    attests. Repeatable. Each must already be configured.

`--disabled`
:   Write the drop-in with `enabled = false`, so it is parked, not active.

# pkg repo remove

Removes the drop-in and, unless `--keep-anchor`, the anchor file it named --
but only when no other configured repository points at that same anchor.

A repository that other configured repositories `consumes` is refused by name,
listing the dependents, since removing it would leave dangling edges that break
every later command.

`--keep-anchor`
:   Leave the trust anchor file on disk.

`--force`
:   Remove anyway. Their edges become dangling, which refuses every later `pkg`
    command until they are fixed.

# pkg repo enable / pkg repo disable

Flips one drop-in's `enabled` and nothing else. URL, anchor path, priority and
`consumes` survive untouched, so parking a repository costs nothing to undo and
never re-fetches or re-pins an anchor.

Toggling to the state a repository is already in is a no-op, reported, exit 0
-- not an error. Neither prompts: the change is trivially reversible and being
cheap is the whole point.

Both refuse a flip that would leave a chain no later command accepts, because
the damage does not surface here -- a dangling edge refuses the *next* `pkg`
command, far from the change that caused it. `disable` refuses while another
enabled repository consumes the target, naming the dependents; `enable` refuses
when the repository's own edge points at one still parked, or when it would
produce two enabled repositories of the same name.

`--force`
:   Flip it anyway, and genuinely break the chain until it is fixed.

# EXAMPLES

## Seeing what is configured

    pkg repo list
    pkg repo list --all
    pkg --json repo list --all | jq -r '.repos[] | "\(.name) \(.priority)"'

## Adding a repository, the right way

Get the fingerprint out-of-band -- from the release notes, the installer media,
a signed announcement -- then:

    pkg repo add http://repo.example:8082/Base \
        --fingerprint 4f3c1a...9a1b

## Getting the fingerprint to compare

    pkg repo add http://repo.example:8082/Base --dry-run

Compare the printed sha256 against your independent source, then re-run with
`--fingerprint`.

## Adding interactively, accepting trust on first use

    pkg repo add http://repo.example:8082/Base

Reads the warning, prints the anchor details, and asks. Understand what you are
accepting: everything from that repository, forever, verifies back to bytes
that server handed you.

## Adding a stack in order

    pkg repo add http://repo.example:8082/Base   --fingerprint 4f3c...
    pkg repo add http://repo.example:8082/Common --fingerprint 71de...
    pkg repo list

Common's attested edge places it above Base automatically; no `--consumes`
needed.

## Adding a repository under a different name

    pkg repo add http://mirror.internal/pub/common \
        --name Common --fingerprint 71de...

## Adding a repository parked

    pkg repo add http://staging:8082/Common \
        --name Staging --disabled --fingerprint 9c2f...
    pkg repo list --all

## Temporarily taking a repository out of the chain

    pkg repo disable Staging
    pkg upgrade --dry-run
    pkg repo enable Staging

## Trying to disable something that is consumed

    pkg repo disable Base

Refused, naming Common as a dependent. That refusal is the point: parking Base
would leave Common's edge dangling and refuse the next command.

## Removing a repository

    pkg repo remove Staging
    pkg repo remove Staging --keep-anchor

## Non-interactive add in CI

    pkg --json repo add http://repo.example:8082/Common \
        --fingerprint "$COMMON_ROOT_SHA256"

`--fingerprint` is required here. `--yes` will not substitute for it.

## Auditing the anchors on a machine

    pkg --json repo list --all \
      | jq -r '.repos[] | "\(.name)\t\(.tuf_root)"'
    sha256sum /etc/pkg/*.root.json

## Recovering from a dangling edge

Every command is refusing with a dangling-consume error:

    pkg repo list --all

Then either re-add the missing repository, re-enable it, or edit the offending
drop-in's `consumes` line by hand.

# JSON

**repo list** emits `repos` with `name`, `priority`, `enabled`, `url`, `path`,
`tuf_root`, `consumes` and `config_path`. The mutating subcommands emit an `ok`
envelope describing what was written or removed.

# EXIT STATUS

0 on success, including a no-op enable or disable. 1 on any refusal: an
unreachable repository, an anchor that does not verify the chain, a fingerprint
mismatch, a name collision, a chain the flip would break, or a declined
confirmation.

# SEE ALSO

pkg(1), pkg-upgrade(1), pkg-list(1), pkg-set(1), pkg-repos.d(5), pkg-chain(7),
pkg-repository-layout(7)

*docs/design/repo.md*, *docs/design/trust.md*, *docs/design/federation.md*
