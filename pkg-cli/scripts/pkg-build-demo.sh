#!/usr/bin/env bash
#
# pkg-build-demo.sh -- the contributor flow end to end, on a package the
# distribution does not ship: fetch an upstream tarball, write a recipe for
# it, `pkg build` it into a local repo, and roll a .pkgtar of that repo.
#
# Needs: pkg built from this tree (cargo build -p pkg-cli); repos configured
# in /etc/pkg/repos.d whose chain publishes the +build set; curl, sha256sum,
# zstd; and the host tools pkg build uses (unshare, systemd-sysusers).
#
# Everything lands in $DEMO_DIR (default ~/.cache/pkg-build-demo -- not /tmp,
# a build sysroot runs to hundreds of MB). The build key is created under
# $DEMO_DIR/config, so your own ~/.config/pkg/build.key is never touched.
#
#   pkg-cli/scripts/pkg-build-demo.sh
#   HELLO_VERSION=2.12.2 DEMO_DIR=/srv/scratch/demo pkg-cli/scripts/pkg-build-demo.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
PKG=${PKG:-$top/target/debug/pkg}
DEMO_DIR=${DEMO_DIR:-$HOME/.cache/pkg-build-demo}
VERSION=${HELLO_VERSION:-2.12.3}
URL=${HELLO_URL:-https://ftp.gnu.org/gnu/hello/hello-$VERSION.tar.gz}

step() { printf '\n==> %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@"; }

if [ ! -x "$PKG" ]; then
    echo "no pkg binary at $PKG; run: cargo build -p pkg-cli" >&2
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
export XDG_CONFIG_HOME=$DEMO_DIR/config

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

[build_deps]
host_only = []
needed = []
EOF
cat "$recipe/recipe.toml"
if command -v designer >/dev/null; then
    run designer fmt --check "$recipe"
fi

step "3. Create a build key"
run "$PKG" keygen

step "4. Build it"
run "$PKG" build "$recipe" --out "$out" --work "$DEMO_DIR/work"

step "5. Roll a .pkgtar of the output repo"
run "$PKG" bundle create --from-repo-dir "$out" --output "$bundle"

step "Done"
echo "recipe:  $recipe/recipe.toml"
echo "repo:    $out"
echo "bundle:  $bundle ($(du -h "$bundle" | cut -f1))"
echo "carries:"
zstd -dc "$bundle" | tar -t | grep 'pkg-meta$' | sed 's/^/  /'
