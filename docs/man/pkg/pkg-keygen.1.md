% PKG-KEYGEN(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-keygen - create the key pkg build signs with

# SYNOPSIS

`pkg keygen` [`--force`]

# DESCRIPTION

Generates an Ed25519 key and writes it to *$XDG_CONFIG_HOME/pkg/build.key*, or
*~/.config/pkg/build.key* when `XDG_CONFIG_HOME` is unset or not an absolute
path, creating the directory if needed.

It is the key pkg-build(1) signs with: every manifest a build emits, and the
TUF metadata of the repository it publishes into, including that repository's
self-signed *metadata/1.root.json*. `pkg build` refuses to run without it, and
says to run this command.

One key per contributor, not one per build. A repository's consumers pin its
*1.root.json* once; a key that changed with every build would make every build
a new, unrelated trust root.

# OPTIONS

`--force`
:   Replace an existing key. See **REPLACING A KEY** below.

All global options apply; see pkg(1).

# THE KEY FILE

32 raw bytes, the Ed25519 seed, at mode 0600: the format `pkg sign --key`
reads, so the same file signs a manifest by hand; see pkg-sign(1). It is
written to a temporary file at 0600 and then moved into place. Without
`--force`, an existing key is never replaced, not even by a concurrent
`pkg keygen`.

Treat it as the private key it is: never in a repository, never readable by
anyone else. Back it up. Losing it means publishing nothing more into the
repositories it signed.

# REPLACING A KEY

An output repository's *1.root.json* names the key that created it, and only
that key can publish into it again. After `pkg keygen --force`, a build into an
existing `--out` directory is refused at publish time. Build into a new
directory, and have its consumers pin the new *1.root.json* in place of the old
one.

# OUTPUT

    wrote build key /home/u/.config/pkg/build.key
      public key 63d3ae8671c5afd7f61344712ec1c7de88088861226b71b8ce9aa59c4013cdff

An existing key without `--force`:

    error: build: /home/u/.config/pkg/build.key already exists; --force replaces it, and every repo signed with the old key then needs its trust anchor re-pinned by whoever consumes it

# JSON

    {
      "ok": true,
      "path": "/home/u/.config/pkg/build.key",
      "public_key": "63d3...cdff"
    }

# FILES

*$XDG_CONFIG_HOME/pkg/build.key*
:   The build key.

# ENVIRONMENT

`XDG_CONFIG_HOME`
:   Base directory for the key. Ignored unless absolute; falls back to
    *$HOME/.config*.

# EXIT STATUS

0 when the key was written. 1 when a key already exists and `--force` was not
given, when neither `XDG_CONFIG_HOME` nor `HOME` is set, or when the write
fails.

# EXAMPLES

## Before the first build

    pkg keygen
    pkg build ./which --out ~/work/out

## Finding the public key later

Every build prints it beside the trust anchor it signed:

    pkg --json build ./which --out ~/work/out --replace | jq -r .public_key

## A second identity

The key path follows `XDG_CONFIG_HOME`, so a second identity is a second
configuration directory:

    XDG_CONFIG_HOME=~/.config-release pkg keygen
    XDG_CONFIG_HOME=~/.config-release pkg build ./which --out ~/release/out

# SEE ALSO

pkg(1), pkg-build(1), pkg-sign(1), pkg-repository-layout(7)

*docs/components/pkg-cli.md*, *docs/design/trust.md*
