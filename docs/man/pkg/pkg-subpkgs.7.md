% PKG-SUBPKGS(7)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-subpkgs - subpackages, content classes, and what a bare name means

# DESCRIPTION

A source build produces several *subpackages*, each a content class carved out
of the build's output. A subpackage is addressed as *name*/*subpkg* and is the
unit `pkg` installs, removes, verifies and tracks.

There is no *main* subpackage. *bin* is a content class (things under
`/usr/bin`), assigned by classification rules, so a package that ships no
executables has no *bin* subpackage at all. Defaulting a bare name to
*name*`/bin` would refuse zlib, bash-completion, the kernel, and every Rust
library crate.

# CONTENT CLASSES

Common classes, in rough order of how often they matter:

`bin`
:   Executables and their direct data.

`lib`
:   Shared libraries.

`data`
:   Architecture-independent runtime data.

`boot`
:   Boot-time artifacts (kernels, initrd content).

`mod`
:   Kernel modules.

`dev`
:   Headers, pkg-config files, unversioned linker symlinks.

`staticdev`
:   Static archives.

`man`
:   Manual pages.

`doc`
:   Documentation.

`info`
:   GNU info pages.

`lang`
:   Translations. Carries a variant suffix, one per locale: *lang/de*,
    *lang/zh_CN*.

`debug`
:   Detached debug symbols.

`debugsrc`
:   The sources those symbols point at.

`source`
:   Source content shipped as a package.

`server`
:   A listening daemon.

# BARE NAMES

A bare *name* expands to the package's *runtime content*: every subpackage the
winning repository carries for that name, minus three groups.

**Build-derived output**
:   `debug`, `debugsrc`, `source`, `man`, `doc`, `info`, `lang`.

**Development content**
:   `dev`, `staticdev`.

**Server daemons**
:   `server`.

`server` is on that list because a daemon is the one content class whose mere
presence changes what the machine *is*. Installing samba for *smbclient*, or
openssh for *ssh*, must not also land *smbd* or *sshd*. Ask for *name*`/server`
by name, or opt the whole machine in with **[install] include_subpkgs** in
pkg.toml(5).

The class is the part before the first slash, so every *lang*`/`*locale*
variant is excluded by the single `lang` entry.

# ADDING BACK WHAT A BARE NAME DROPS

Two mechanisms, with different scope.

**Per invocation**
:   Name the subpackage: `pkg install vim/man openssl/dev`.

**Per machine**
:   **[install] include_subpkgs** in pkg.toml(5) adds selectors to every
    bare-name expansion. An entry is a bare class (`man`, matching that class
    and all its variants) or a class/variant pair (`lang/zh_CN`, matching only
    that variant).

An explicit *name*`/`*subpkg* is validated against the repository, never passed
through. A subpackage the winning repository does not carry is refused by name,
listing what is on offer, rather than becoming a resolver goal with no
candidates.

# MULTI-INSTALLABLE PACKAGES

A package marked multi-installable (the kernel is the canonical case) is
tracked per version-release rather than per name. Its state directory carries a
*variant* component, and pkg-query(1) prints "**(variant
\<version>-\<release>)**" next to it. Several versions coexist by design.

# PATH ENCODING

A subpackage name can contain characters a path cannot carry verbatim. On disk
and in target keys the logical name is escaped: for example *lang/en@boldquot*
becomes *lang/en\\x40boldquot*. This affects pkg-repository-layout(7) and
nothing an operator types.

# EXAMPLES

## Seeing what a name actually carries

    pkg list --all --collapse=none | grep '^gzip'

The default is collapsed instead: one row per package, with the runtime classes
in brackets and every non-runtime subpackage still on its own row.

    pkg list --all | grep '^gzip'

`--collapse` is global (pkg(1)), so the same two levels fold a transaction
plan, a compose closure and a search result.

## Seeing which subpackages a bare install would pick

The plan collapses runtime subpackages by default, which is exactly what this
question is about -- so ask for the flat list:

    pkg install gzip --dry-run --collapse=none
    pkg -vvv install gzip --dry-run 2>&1 | grep '^.*goal:'

## Installing development content

    pkg install openssl/dev zlib/dev

## Making manual pages the default on this machine

In `/etc/pkg.toml`:

    [install]
    include_subpkgs = ["man"]

## Adding one locale, not all of them

    [install]
    include_subpkgs = ["lang/en_US", "lang/nl"]

## Installing a daemon deliberately

    pkg install openssh          # ssh, scp, ssh-keygen
    pkg install openssh/server   # and sshd

## Asking for a subpackage that does not exist

    pkg install zlib/bin

Fails by name and lists the subpackages zlib actually has.

# SEE ALSO

pkg(1), pkg-install(1), pkg-list(1), pkg-query(1), pkg.toml(5), pkg-chain(7),
pkg-sets(7), pkg-repository-layout(7)

*docs/design/naming.md*, *docs/components/autobuilder-classify.md*,
*docs/design/debuginfo.md*
