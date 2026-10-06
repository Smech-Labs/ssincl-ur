% PKG-BUILD(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-build - build a recipe directory into a signed local repository

# SYNOPSIS

`pkg build` *recipe-dir* `--out` *DIR* [`--with` *SPEC*]... [`--trust-key`
*HEX*]... [`--work` *DIR*] [`--keep`] [`--replace`]

# DESCRIPTION

Builds one recipe on this machine and publishes the result into a local
repository you own. It is the contributor's entry point: write or edit a
recipe, build it, then install what came out or hand it to someone as a
*.pkgtar* bundle.

*recipe-dir* is a recipe directory as the registry keeps it: *recipe.toml* plus
any *patches/* and *overrides.lua*. Its `[recipe]` block names the package,
version and release that come out.

A build runs these steps:

1. Load the build key. Without one, `pkg build` stops and names pkg-keygen(1).

2. Fetch the upstream sources the recipe names, check their SHA-256, and detect
   which build-system probe applies (autotools, cmake, meson, cargo, ...).

3. Resolve a buildroot from the repository chain; see **THE BUILDROOT** below.

4. Compose that buildroot into a scratch sysroot, verifying every manifest's
   signature, and generate its `/etc/passwd` and `/etc/group` from the
   sysroot's own *sysusers.d* with the host's `systemd-sysusers`.

5. Run the recipe's configure, build and install phases once, sandboxed against
   that sysroot, and split the result into subpackages.

6. Publish every subpackage into `--out`, signed with the build key.

This is not a verification of the distribution's own build. `pkg build` runs
the build policy against whatever the chain offers today and produces a new
artifact. It makes no claim that the bytes match the published package of the
same version, and usually they will not, because the buildroot differs. To
reproduce a published build from its pinned inputs, use
`pkg provenance rebuild`; see pkg-provenance(1).

# THE BUILD KEY

Every build is signed with one per-user key, *$XDG_CONFIG_HOME/pkg/build.key*,
created by pkg-keygen(1). `pkg build` never invents one:

    error: build: no build key at /home/u/.config/pkg/build.key; create one with `pkg keygen`

The key signs each manifest and the output repository's TUF metadata, including
the self-signed *metadata/1.root.json* the first build writes. That file is the
repository's trust anchor: whoever consumes the repository pins it once. One
key per contributor, rather than one per build, is what makes that pin last.

# THE BUILDROOT

The sysroot a recipe builds in is resolved from the same repository chain
pkg-install(1) uses -- the drop-ins in `/etc/pkg/repos.d`, or `--repo-url` and
`--tuf-root` when given -- never from the host's `/usr`. It is made of:

`+build`
:   The build floor: the toolchain and the build systems every recipe compiles
    with. Some repository in the chain must publish this set:

        error: build: no repo in the chain publishes +build, the build floor every recipe is staged onto; configure one that does

`+build-`*probe*
:   The tools the winning probe needs beyond the floor, when the chain
    publishes such a set (`+build-rustcrate`, `+build-pep517`). A probe with no
    set needs nothing past the floor.

`[build_deps]`
:   The recipe's `needed` and `host_only` entries.

`--with`
:   Extra packages, for this run only.

`elfutils`
:   Always, for `eu-strip`.

The whole set is closed over runtime requirements, so a tool's own libraries
and interpreters come along. Everything the chain cannot supply is reported at
once, and the build does not start:

    error: build: the chain cannot supply the buildroot:
      zstd/staticdev: zstd has no subpackage staticdev
      ghost: no repo in the chain pins ghost

Every buildroot manifest must be signed by a trusted key: one that signed a
package installed on this machine, or one given with `--trust-key`.

`pkgconfig:` build dependencies (the `-sys` crate case) are not supported yet
and are refused by name.

## Which subpackages a name brings in

A bare name here does not follow the *runtime content* rule of pkg-subpkgs(7).
It follows the rules the build farm stages its buildroots by, so a recipe
builds the same way in both places:

**+build and +build-\<probe> members**
:   Host content: `bin`, `data`, `lib`. Never `dev`: the floor and the probe
    tools are run, not compiled against.

**[build_deps] needed**, `host_only` and `--with`
:   Everything build-relevant. `dev` and `staticdev` are included; only
    `debug`, `debugsrc`, `source`, `mod`, `man`, `info`, `doc` and `lang` are
    left out.

*name*/*subpkg*
:   Exactly that subpackage, anywhere in the list above. This is how the floor
    asks for `glibc/dev` while leaving the rest of glibc at host content.

`--with` takes only those two forms; `+`*set* and *name*=*version* are not
accepted there.

# THE OUTPUT REPOSITORY

`--out` is an ordinary signed repository, created by the first build and grown
by every build after it; see pkg-repository-layout(7). Each build moves the
repository's pointer for its package to the version it just built, so the
repository's current set is the latest build of everything ever built into it.
Older builds stay on disk as history; nothing resolves to them.

A second build of an N-V-R the repository already holds is accepted when it
reproduces the same bytes, and refused when it does not, as a published
repository must:

    error: build: ...; bump [recipe].release, or pass --replace to retract the build already in /home/u/work/out

While iterating on a recipe, `--replace` retracts the old build and publishes
the new one in its place. Bump `release` once the result goes to anyone else.

# USING THE OUTPUT

Bundling the output repository takes one command; see **Rolling a .pkgtar**
below. Installing or composing from it means putting it in the chain, above the
repositories it was built against. A drop-in in `/etc/pkg/repos.d` (see
pkg-repos.d(5)):

    name     = "local"
    path     = "/home/u/work/out"
    priority = 30
    enabled  = true
    consumes = ["Sandcastle-Common"]

A local `path` repository takes no trust anchor. From then on pkg-install(1),
pkg-compose(1) and pkg-bundle(1) resolve through it like any other repository:
its own packages are read from the directory, and their dependencies are
fetched from the rest of the chain.

## Rolling a .pkgtar

    pkg bundle create --from-repo-dir /home/u/work/out \
        --output mywork.pkgtar

`--from-repo-dir` puts the output repository on top of the configured chain for
that one command and reads its *metadata/* for the roots, so bundling needs no
drop-in. The bundle's own TUF metadata is signed with the build key and lists
everything the bundle carries, which is what lets the dependencies travel
visibly with it. With no `--closure`, the bundle holds everything the output
repository currently ships -- every package built into it, every subpackage --
and nothing else. The repository directory is the unit: to leave something out
of a bundle, build it into a different `--out`. Pass `--full-closure` to carry
what those packages need at runtime as well, for a machine that has none of the
distribution to resolve against; see pkg-bundle(1).

To bundle only part of it, name the roots with `--closure`, in the spec grammar
of pkg(1):

*name*
:   The package's runtime content: every subpackage except `debug`, `debugsrc`,
    `source`, `man`, `doc`, `info`, `lang`, `dev`, `staticdev` and `server`.
    `--closure which` bundles `which/bin`. This is the install rule, not the
    buildroot rule above.

*name*/*subpkg*
:   Exactly that subpackage, as in `--closure which/man`. The name is split at
    the first `/`, so `coreutils/lang/af` is coreutils' subpackage `lang/af`.

`+`*set*
:   Every member of a set published in the chain.

A name is resolved by chain position: the first repository in the chain that
carries it supplies it, which is why the output repository has to sit above the
repositories it was built against, and why `--from-repo-dir` puts it on top.
*name*=*version* is refused, because a bundle is built from the chain's current
set, and no spec takes an `@`*repo* suffix.

Without `--closure`, every package the output repository lists must resolve
through the chain to exactly the build it lists -- the same bytes, not merely
the same version. If the repository is not in the chain, or a higher-priority
repository carries the same name, the bundle is refused naming those packages
rather than silently carrying another build.

# OPTIONS

*recipe-dir*
:   Required. The recipe directory to build.

`--out` *DIR*
:   Required. The local repository to publish into. Created on first use.

`--with` *SPEC*
:   Repeatable. An extra package for the buildroot, *name* or *name*/*subpkg*,
    staged as a `[build_deps]` entry would be. For trying a build dependency
    before declaring it; a recipe that needs it should say so.

`--trust-key` *HEX*
:   Repeatable. An Ed25519 public key trusted to sign buildroot manifests,
    beyond the keys that signed this machine's installed packages. Needed on a
    machine with nothing installed from the chain it builds against.

`--work` *DIR*
:   Scratch directory for the sysroot, the source cache and the build tree.
    Default *$XDG_CACHE_HOME/pkg/build/\<name>-\<version>-\<release>*. A
    sysroot runs to hundreds of megabytes, which is why the default is not
    `/tmp`. The tree is removed after a successful build unless `--keep`, so a
    directory named here must not exist, be empty, or be one pkg made (it
    carries a *.pkg-work* marker); anything else is refused before it is
    touched.

`--keep`
:   Keep the scratch directory after a successful build. A failed build always
    keeps it, and says where.

`--replace`
:   Retract a build of the same N-V-R from `--out` before publishing, instead
    of refusing the new one.

All global options apply; see pkg(1). `-v` reports each phase with its counts;
the build log itself always goes to stderr.

# OUTPUT

    published 5 subpackage(s) into /home/u/work/out
      which/bin 2.25-9.x86_64
      which/debug 2.25-9.x86_64
      which/debugsrc 2.25-9.noarch
      which/info 2.25-9.noarch
      which/man 2.25-9.noarch
    trust anchor /home/u/work/out/metadata/1.root.json (key 63d3...cdff)

# JSON

    {
      "ok": true,
      "out": "/home/u/work/out",
      "root_json": "/home/u/work/out/metadata/1.root.json",
      "public_key": "63d3...cdff",
      "packages": [
        {
          "name": "which",
          "subpkg": "bin",
          "version": "2.25",
          "release": 9,
          "arch": "x86_64",
          "payload_sha256": "d830...d6c5"
        }
      ]
    }

# FILES

*$XDG_CONFIG_HOME/pkg/build.key*
:   The build key. See pkg-keygen(1).

*$XDG_CACHE_HOME/pkg/build/*
:   Default scratch space, one directory per N-V-R.

*\<out>/metadata/1.root.json*
:   The output repository's trust anchor.

# ENVIRONMENT

`XDG_CONFIG_HOME`
:   Where the build key lives. Falls back to *~/.config*.

`XDG_CACHE_HOME`
:   Base for the scratch directory. Falls back to *~/.cache*.

`UR_SYSUSERS_BIN`
:   The `systemd-sysusers` binary run against the sysroot. The build host needs
    it, and unshare(1) from util-linux.

# EXIT STATUS

0 when every subpackage was published. 1 on any failure: no key, a recipe that
does not load, no applicable probe, a buildroot the chain cannot supply, a
failed build phase, or a refused publish.

# EXAMPLES

## A first build

    pkg keygen
    pkg build ./which --out ~/work/out

## Iterating on a recipe

    $EDITOR ./which/recipe.toml
    pkg build ./which --out ~/work/out --replace

## Trying a build dependency before declaring it

    pkg build ./foo --out ~/work/out --with zlib --with xz/dev

## Looking inside a build

    pkg -v build ./which --out ~/work/out --keep
    ls ~/.cache/pkg/build/which-2.25-9/sysroot

## Installing what you built

With the output repository in the chain (see **USING THE OUTPUT**):

    pkg install which
    pkg query which

## Handing it to someone

    pkg bundle create --from-repo-dir ~/work/out --output which.pkgtar

Just the binary and what it needs:

    pkg bundle create --from-repo-dir ~/work/out \
        --output which-bin.pkgtar --closure which

# SEE ALSO

pkg(1), pkg-keygen(1), pkg-bundle(1), pkg-install(1), pkg-provenance(1),
pkg-repo(1), pkg-repos.d(5), pkg-chain(7), pkg-sets(7), pkg-subpkgs(7),
pkg-repository-layout(7)

*docs/components/pkg-cli.md*, *docs/components/pkg-build.md*,
*docs/design/buildroot.md*, *docs/design/recipes.md*
