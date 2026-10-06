% PKG-SEARCH(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-search - search the repository chain by name, capability or file

# SYNOPSIS

`pkg search` [*options*] *query*

`pkg find` [*options*] *query*

# DESCRIPTION

Searches the repository chain, or the installed set alone under `--installed`.
By default the query is matched against package names; each flag adds another
subject to match against, and the results are unioned.

Name matching is a substring match. Capability matching is against the
*namespace*:*name* form, so `soname:libc.so.6`, `pkgconfig:glib-2.0`.

`--file` is the odd one out: it searches the repository chain *and* the
installed set, and each hit says which it came from. If installed state cannot
be read, a warning is printed and the repository half of the answer is still
produced.

# OPTIONS

`--provides`
:   Also match packages whose *provides* capabilities contain the query.

`--requires`
:   Also match packages whose *requires* capabilities contain the query.

`--conflicts`
:   Also match packages whose *conflicts* capabilities contain the query.

`--file`
:   Also match packages that ship a file the query names.

`--installed`
:   Answer from the installed set alone, never consulting the repository chain.
    Building the chain index means parsing every current manifest in it --
    seconds, and effectively the whole cost of the command -- so a question
    about this machine is far cheaper asked this way. Combines with `--file` to
    ask which installed package ships a path.

All global options apply; see pkg(1).

# FILE MATCHING

The same rules apply whether the subject is the chain or, under `--installed`,
this machine. Matching is case-sensitive, and the slash picks the subject:

- A query containing `/` matches the whole path: `/usr/bin/gzip`.

- A query without one matches the file name alone: *gzip*, which will not match
  `/usr/bin/gzip.1` or `/usr/share/doc/gzip/README`.

Two glob characters apply to whichever subject that chose:

`*`
:   Any run of characters, `including` `/`.

`?`
:   Exactly one character.

So `'*.so.6'` asks for a file name at any depth, and `'/usr/lib64/*'` asks for
a directory's contents. Quote globs so the shell does not eat them.

# OUTPUT

Name and capability hits, collapsed to one row per package with the runtime
subpackage classes in brackets:

    alsa-lib      1.2.16.1  [/bin, /lib]
    alsa-lib/dev  1.2.16.1

A capability hit appends what matched, past the bracket. What matched is also
part of what may share a row, so two subpackages that matched for different
reasons never fold together:

    openssl  3.5.7  [/lib]  (provides soname:libssl.so.3)

`--collapse=`*none* gives one row per subpackage instead; see pkg(1). File hits
are a separate table, never collapsed -- a path lives in exactly one
subpackage:

    source     package    version  path
    installed  gzip/bin   1.13-4   /usr/bin/gzip
    Common     gzip/bin   1.13-4   /usr/bin/gzip

With nothing found:

    (no matches)

# JSON

    {
      "ok": true,
      "query": "gzip",
      "hits": [ { "name":..., "subpkg":..., "version":...,
                  "matched": [ { "rel": "provides", "capability": "..." } ] } ],
      "file_hits": [ { "source":..., "name":..., "subpkg":...,
                       "version":..., "release":..., "path":... } ]
    }

# EXAMPLES

## By name

    pkg search vim
    pkg search compress

## Who provides a shared library

    pkg search --provides soname:libc.so.6
    pkg search --provides soname:libssl.so.3

## Who provides a pkg-config module

    pkg search --provides pkgconfig:glib-2.0

## Who needs a shared library

Useful before removing something:

    pkg search --requires soname:libfoo.so.1

## What conflicts with a capability

    pkg search --conflicts file:/usr/bin/awk

## Which package owns a path

    pkg search --file /usr/bin/gzip

## Which package ships a file, wherever it lives

    pkg search --file gzip

## Every shared library at version 6

    pkg search --file '*.so.6'

## Everything under a directory

    pkg search --file '/usr/lib64/pkgconfig/*'
    pkg search --file '/etc/*'

## Single-character wildcard

    pkg search --file 'gz?p'

## Combining subjects

Name, provides and file in one query:

    pkg search ssl --provides --file

## Scripting

    pkg --json search --provides soname:libz.so.1 \
      | jq -r '.hits[] | "\(.name)/\(.subpkg)"'

Is a path owned by anything at all?

    pkg --json search --file /usr/bin/gzip | jq '.file_hits | length'

Only the installed half:

    pkg --json search --file /usr/bin/gzip \
      | jq '.file_hits[] | select(.source == "installed")'

## Asking only about this machine

    pkg search --installed vim
    pkg search --installed --file /usr/bin/gzip
    pkg search --installed --provides soname:libc.so.6

Cheaper than the jq filter above, because the chain index is never built at all
rather than built and then discarded.

## Searching a repository that is not configured

    pkg --repo /srv/mirror/Common --repos-dir /nonexistent search vim

## Why a search is slow

    pkg -v search --file '*.so'

The `-v` lines show the index build, which is the expensive part on a large
chain. If the answer only concerns this machine, `--installed` skips that phase
entirely.

# EXIT STATUS

0 whether or not anything matched. An empty result is not an error.

# SEE ALSO

pkg(1), pkg-list(1), pkg-info(1), pkg-query(1), pkg-install(1), pkg-chain(7),
pkg-subpkgs(7)

*docs/design/dependency-kinds.md*
