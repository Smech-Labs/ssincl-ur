% PKG-CHAIN(7)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-chain - how pkg orders repositories and decides which build is current

# DESCRIPTION

Every `pkg` command that names a package resolves it against the *chain*: the
configured repositories arranged in a precedence order, highest first.

The chain is not a version comparison. Two rules govern it, and neither one
looks at a version number.

## Position decides

The first repository in the chain that *pins* a name answers for that name,
full stop.

A repository that has deleted a package simply has no pin for it, and so has no
answer. Its archived copy can never win by sorting higher. This is what makes
deletion in a higher repository mean something: Base dropping *openssh* leaves
it with no pin, so Common's pin is the pin.

A repository that publishes no pins at all (a bare development directory) is
consulted only if no repository above it pins the name. In that case its index
must hold exactly one build for the identifier; several coexisting builds with
no pointer naming a current one is an error, never a silent maximum. The error
names the versions and tells you to pass *name*`=`*version* or to publish the
repository properly.

## Shadowing is name-level

Every subpackage of a name comes from the one repository that wins that name.
There is no subpackage-level fall-through.

This matters because two repositories can publish the same name at the same
version-release with different payloads: Common ships *expect/debugsrc* where
Base does not, and their *expect/bin* payloads differ even at an identical
version. Assembling a package from two repositories at once would produce a
machine that exists nowhere upstream.

## Identity, not comparison

The pin is a *named pointer*, not a version floor. Convergence asks whether the
installed artifact *is* the artifact the pin names, comparing payload digests.
Three consequences:

- Moving a package from Base to Common is real work even at an identical
  version-release, because the payload digests differ.

- A release bump that reproduced identical bytes is not work at all and is left
  alone.

- A downgrade needs no special case. The pin points where it points.

# ORDERING

The configured repositories are ordered by three rules, applied in order:

1. **Attested consume edges win.** A repository states its own position in its
   signed metadata (*metadata/provisional_pins.json*). Common attests that it
   consumes Base, so Common sits above Base regardless of what the local
   configuration guesses.

2. **Configured consume edges** order repositories that publish no attested
   edge. See the `consumes` key in pkg-repos.d(5).

3. `Priority` (descending) orders repositories that no edge relates.

A consumed repository can never outrank its consumer, whatever the priorities
say.

The following are refused rather than silently ordered:

- a `consumes` edge naming a repository that is not configured (dangling
  consume);

- a cycle in the consume edges;

- two enabled drop-ins carrying the same `name`;

- `url` without `tuf_root`;

- `url` and `path` together.

A dangling edge does not surface where it was created. It refuses the *next*
`pkg` command, which is why pkg-repo(1) checks the post-change chain before
writing anything.

# WHERE PINS COME FROM

Above every repository sit the local pins in `/etc/pkg/pins.d`, written by
pkg-pin(1) and pkg-rollback(1) or by hand. A name pinned there resolves to that
build first, which is how a rollback survives the next upgrade; see
pkg-pins.d(5).

For each repository in the chain, `pkg` reads the current pointer from the
first of these that exists:

1. *metadata/pins.json* -- the blessed pins.

2. *metadata/provisional_pins.json* -- the staged pins, used when no blessed
   set has been published yet.

3. *metadata/targets.json* -- the TUF target list, which already names one
   build per identifier.

`pkg upgrade --provisional` deliberately converges onto *provisional_pins.json*
even when a blessed *pins.json* exists. See pkg-upgrade(1).

Set membership comes from *metadata/sets.json*, which is unioned across the
chain rather than shadowed. See pkg-sets(7).

# BYPASSING THE CHAIN

Naming repositories on the command line with `--repo-url` and `--tuf-root`
overrides the configured set entirely. That is a deliberate bypass, used for
testing. `--repo` alone points at a single local repository and is what a
machine with no *repos.d* falls back to.

# EXAMPLES

## Seeing the configured order

    pkg repo list
    pkg repo list --all

This view is deliberately offline: it shows what *repos.d* describes. The
runtime order can differ, because attested edges fetched from the repositories
themselves outrank the configuration.

## Seeing the runtime order

The chain is announced at `-v`:

    pkg -v list --all | head -0
    pkg -v upgrade --dry-run 2>&1 | grep chain

## Which repository answers for a name

    pkg list --all | grep '^openssh'
    pkg set show +console

`pkg set show` prints, per member, which repository contributed it and what it
resolves to, which is the quickest way to see the chain make a decision.

## Diagnosing a held package

    pkg upgrade --dry-run

A line reading "**held (no repo in the chain pins these): ...**" means exactly
what it says: no repository in the chain answers for that name any more.
Nothing is removed and nothing is guessed. Either a repository is disabled that
should not be, or the package genuinely left the distribution.

## Testing a staging repository without reconfiguring

    pkg --repo-url http://staging:8082/Common \
        --tuf-root /etc/pkg/common.root.json \
        upgrade --dry-run

# SEE ALSO

pkg(1), pkg-repo(1), pkg-upgrade(1), pkg-set(1), pkg-repos.d(5),
pkg-repository-layout(7), pkg-sets(7), pkg-subpkgs(7)

*docs/design/repo.md*, *docs/design/federation.md*,
*docs/design/staged-promotion.md*
