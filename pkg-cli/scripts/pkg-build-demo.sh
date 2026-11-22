#!/usr/bin/env bash
#
# pkg-build-demo.sh -- the contributor flow end to end, on a package the
# distribution does not ship: fetch an upstream tarball, write a recipe for
# it, `pkg build` it into a local repo, roll a .pkgtar of that repo, and print
# the `pkg bundle install` line -- trust key included -- that installs it.
#
# Run it from a scratch directory: everything it makes lands in ./pkg-build-demo
# there, and nothing outside that subdirectory is touched. Give it a few GB on
# a real filesystem -- a build sysroot runs to hundreds of MB, so a tmpfs is a
# poor choice.
#
#   cd ~/scratch && /path/to/pkg-cli/scripts/pkg-build-demo.sh
#   HELLO_VERSION=2.12.2 DEMO_DIR=demo pkg-build-demo.sh
#
# Symlink it anywhere -- ~/bin, /usr/local/bin -- and it still works: it
# resolves its own path to find the pkg built in the tree it came from. Failing
# that it uses the pkg on PATH, so a copy outside a checkout works too, as long
# as that pkg is new enough to have `pkg build`. PKG=/path/to/pkg overrides.
#
# Needs: pkg built from this tree (cargo build -p smech-pkg-cli); repos configured
# in /etc/pkg/repos.d whose chain publishes the +build set; curl, sha256sum,
# zstd; and the host tools pkg build uses (unshare, systemd-sysusers).
set -euo pipefail

# $0 is wherever the script was invoked from, which may be a symlink pointing
# into the tree from anywhere. Resolve it, so the tree this script belongs to
# is the one searched for a built pkg -- not the directory the link sits in.
self=$(readlink -f "$0")
here=$(dirname "$self")
top=$(cd "$here/../.." && pwd)
DEMO_DIR=${DEMO_DIR:-pkg-build-demo}
VERSION=${HELLO_VERSION:-2.12.3}
URL=${HELLO_URL:-https://ftp.gnu.org/gnu/hello/hello-$VERSION.tar.gz}

step() { printf '\n==> %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@"; }

# Which pkg to demonstrate: an explicit $PKG, else the one built in this
# script's own tree, else whatever is installed. The last case is what makes a
# copy of this script work outside a checkout at all.
if [ -n "${PKG:-}" ]; then
    PKG=$(readlink -f "$PKG")
elif [ -x "$top/target/release/pkg" ]; then
    PKG=$top/target/debug/pkg
elif command -v pkg >/dev/null 2>&1; then
    PKG=$(readlink -f "$(command -v pkg)")
else
    echo "no pkg found: build one (cargo build -p smech-pkg-cli) or set PKG=/path/to/pkg" >&2
    exit 1
fi
if [ ! -x "$PKG" ]; then
    echo "not executable: $PKG" >&2
    exit 1
fi

# Put it first on PATH, so every command below reads as a contributor would
# type it, and confirm that is the one answering.
bindir=$(dirname "$PKG")
export PATH="$bindir:$PATH"
if [ "$(readlink -f "$(command -v pkg)")" != "$PKG" ]; then
    echo "pkg on PATH is $(command -v pkg), not $PKG" >&2
    exit 1
fi
# An installed pkg may predate `pkg build`; say so here rather than at step 4.
if ! pkg build --help >/dev/null 2>&1; then
    echo "$PKG has no 'build' subcommand; build a current one: cargo build -p smech-pkg-cli" >&2
    exit 1
fi

# Start clean, but only ever delete a directory this script made. A kept
# sysroot carries 0555 dirs, so open them up before removing.
if [ -e "$DEMO_DIR" ]; then
    if [ ! -e "$DEMO_DIR/.pkg-build-demo" ]; then
        echo "$DEMO_DIR exists and was not made by this script; refusing to remove it" >&2
        exit 1
    fi
    chmod -R u+w "$DEMO_DIR"
    rm -rf "$DEMO_DIR"
fi
mkdir -p "$DEMO_DIR"
touch "$DEMO_DIR/.pkg-build-demo"

# The key is the one thing that cannot be a relative path: pkg ignores a
# relative XDG_CONFIG_HOME, as the XDG spec says to, and would fall back to
# ~/.config -- writing the real build key of whoever runs this.
export XDG_CONFIG_HOME="$(cd "$DEMO_DIR" && pwd)/config"

recipe=$DEMO_DIR/hello
out=$DEMO_DIR/out
bundle=$DEMO_DIR/hello-$VERSION.pkgtar

step "1. Fetch the upstream tarball"
mkdir -p "$DEMO_DIR/download"
tarball=$DEMO_DIR/download/$(basename "$URL")
run curl -fsSL -o "$tarball" "$URL"
sha=$(sha256sum "$tarball" | cut -d' ' -f1)
echo "sha256 $sha"

step "2. Write a recipe for it"
mkdir -p "$recipe"
cat > "$recipe/recipe.toml" <<EOF
[recipe]
name = "hello"
version = "$VERSION"
release = 1
description = "GNU hello -- the canonical example of a GNU package"
homepage = "https://www.gnu.org/software/hello/"
license_hint = "GPL-3.0-or-later"
summary = """
GNU hello prints a friendly greeting. It exists to show how a GNU package
is laid out and built, which also makes it a good first recipe.
"""

[[source]]
name = "hello"
url = "$URL"
sha256 = "$sha"
unpack_to = "."
EOF
# A recipe is a directory -- recipe.toml plus any patches/ and overrides.lua --
# so show the shape before the content.
run ls -l "$recipe"
run cat "$recipe/recipe.toml"
if command -v designer >/dev/null; then
    run designer fmt --check "$recipe"
fi

step "3. Create a build key"
run pkg keygen

step "4. Build it"
run pkg build "$recipe" --out "$out" --work "$DEMO_DIR/work"

step "5. Roll a .pkgtar of the output repo"
run pkg bundle create --from-repo-dir "$out" --output "$bundle"

# Printed, not run: installing needs root and changes the system this runs on.
# A .pkgtar leaves out its own trust anchor, so a system that has never
# installed anything signed by this build key has to be told the key by hand.
step "6. Install the bundle"
key=$(grep -o '"public" *: *"[0-9a-f]*"' "$out/metadata/1.root.json" | cut -d'"' -f4 | sort -u)
if [ "$(printf '%s\n' "$key" | wc -l)" -ne 1 ] || [ -z "$key" ]; then
    echo "expected exactly one signing key in $out/metadata/1.root.json, found: ${key:-none}" >&2
    exit 1
fi
echo "signed by build key $key; to install it, as root:"
echo "  pkg bundle install $(readlink -f "$bundle") --trust-key $key"

step "Done"
echo "recipe:  $recipe/recipe.toml"
echo "repo:    $out"
echo "bundle:  $bundle ($(du -h "$bundle" | cut -f1))"
carried=$(zstd -dc "$bundle" | tar -t | grep -c 'pkg-meta$')
echo "carries: $carried package(s); everything but the translations:"
zstd -dc "$bundle" | tar -t | grep 'pkg-meta$' | grep -v '/lang/' | sed 's/^/  /'
