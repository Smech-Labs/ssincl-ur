% PKG-REPOS.D(5)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-repos.d - repository drop-in configuration for pkg

# SYNOPSIS

`/etc/pkg/repos.d/*.toml`

`/etc/pkg/*.root.json`

# DESCRIPTION

Repositories are configured as drop-in TOML files under `/etc/pkg/repos.d`, one
file per repository, so a repository can be added or parked by adding or
editing a single file.

Only files whose name ends in `.toml` are read. Files are read in filename
order, which is why the conventional name carries a numeric prefix; the actual
precedence order is computed afterwards from consume edges and priorities (see
pkg-chain(7)).

A missing directory is not an error. It means "no configured repositories",
which lets `pkg --repo` or `pkg --repo-url` stand alone.

The directory is overridable per invocation with `pkg --repos-dir`.

Hand-editing works, but pkg-repo(1) is the supported way to manage these files:
it derives the name, fetches and checks the trust anchor, picks a priority,
validates the resulting chain, and writes both files atomically.

# KEYS

Unknown keys are an error.

`name` *=* `"STRING"`
:   Required. The repository's name, as the chain and error messages refer to
    it, and as other drop-ins name it in `consumes`. Must not be empty. Two
    enabled drop-ins carrying the same name are refused.

`url` *=* `"STRING"`
:   Base URL of a remote repository, for example *http://host:8082/Common*.
    Metadata is expected under *\<url>/metadata/*. Requires `tuf_root`.
    Mutually exclusive with `path`.

`tuf_root` *=* `"PATH"`
:   Path to the TUF trust anchor (*1.root.json* content) for this repository.
    Required whenever `url` is set: remote manifests need a trust anchor. The
    anchor must be obtained out-of-band, never over the same URL the metadata
    lives at. See **TRUST ANCHORS** below.

`path` *=* `"PATH"`
:   Filesystem path to a local repository root. Mutually exclusive with `url`.
    Its metadata is read unverified, so it takes no `tuf_root`.

`priority` *=* `INTEGER`
:   Chain priority. Higher sorts earlier among repositories that no consume
    edge relates. Default 0. A consumed repository can never outrank its
    consumer, whatever the priorities say.

`enabled` *=* `true`|`false`
:   Whether the repository participates. Default `true`. A disabled drop-in
    keeps its URL, anchor, priority and edges, so parking a repository costs
    nothing to undo.

`consumes` *=* [*"NAME"*, ...]
:   Repositories this one sits on top of. Default: empty.

    This is a *fallback* only. A repository that attests its own consume edge
    in its signed metadata (*metadata/provisional_pins.json*) outranks whatever
    the local configuration guesses. The key exists for repositories that
    publish no edge.

    Every name listed must be configured. An edge to an absent repository is a
    dangling consume, which refuses every later `pkg` command.

# EXACTLY ONE OF url OR path

Setting both, or neither, is refused. So is `url` without `tuf_root`, and
`path` with one: an anchor there would promise a check that never runs. These
are hard errors at load time, so they surface on the very next `pkg` command
rather than as a silent misresolution.

# FILE NAMING CONVENTION

`pkg repo add` writes:

`/etc/pkg/repos.d/<priority>-<lowercase-name>.toml`
:   The drop-in, with the priority zero-padded to two digits.

`/etc/pkg/<lowercase-name>.root.json`
:   The trust anchor, one directory above *repos.d*.

This matches what an image bake writes, so a machine installed from an image
and a machine configured by hand end up with the same layout. Nothing enforces
the convention; the chain is computed from the file contents, not the names.

# TRUST ANCHORS

The anchor is the operator's root of trust for a remote repository. Everything
the client accepts from that repository -- metadata, manifests, payload digests
-- is verified back to it.

An anchor cannot be authenticated by fetching it. The bytes arrive from the
very server they would authenticate, and these base URLs are routinely plain
HTTP, so a machine-in-the-middle hands back its own root and every later check
verifies happily against it. The root must arrive already trusted: with the
installer, on removable media, baked into a release image, or as a fingerprint
compared out-of-band.

`pkg repo add --fingerprint` is the authenticated path. Without it, `add` is
trust-on-first-use, says so, and requires an interactive confirmation that
`--yes` will not satisfy. See pkg-repo(1).

# EXAMPLES

## A two-repository machine

`/etc/pkg/repos.d/10-base.toml`

    name = "Base"
    url = "http://repo.example:8082/Base"
    tuf_root = "/etc/pkg/base.root.json"
    priority = 10
    enabled = true

`/etc/pkg/repos.d/20-common.toml`

    name = "Common"
    url = "http://repo.example:8082/Common"
    tuf_root = "/etc/pkg/common.root.json"
    priority = 20
    enabled = true
    consumes = ["Base"]

Common sits above Base. If Common attests the same edge in its own metadata,
the `consumes` line here is redundant but harmless.

## A local mirror

    name = "Mirror"
    path = "/srv/mirror/Common"
    priority = 30
    enabled = true

## A parked repository

    name = "Staging"
    url = "http://staging:8082/Common"
    tuf_root = "/etc/pkg/staging.root.json"
    priority = 90
    enabled = false

Re-enable it without re-fetching or re-pinning the anchor:

    pkg repo enable Staging

## Listing what is configured

    pkg repo list
    pkg repo list --all

## Checking a hand-edit before it bites

Any read-only command loads and validates the whole directory, so this is a
cheap syntax and chain check:

    pkg repo list --all

A dangling edge, a cycle, a duplicate name, a missing `tuf_root`, or an unknown
key all fail here, naming the file.

## Adding a repository properly

    pkg repo add http://repo.example:8082/Common --dry-run
    pkg repo add http://repo.example:8082/Common \
        --fingerprint 71de...02c4

## Pointing one invocation somewhere else entirely

    pkg --repos-dir /tmp/alt-repos.d list --all
    pkg --repos-dir /nonexistent --repo /srv/local list --all

# SEE ALSO

pkg(1), pkg-repo(1), pkg.toml(5), pkg-chain(7), pkg-repository-layout(7)

*docs/design/repo.md*, *docs/design/trust.md*, *docs/design/federation.md*
