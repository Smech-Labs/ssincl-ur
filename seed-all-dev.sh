#!/bin/bash
# Queue every upstream package in the dev recipe registry as a ready-to-go
# stage1 seed.
#
# For each recipe under data/recipes/dev/recipes/ that has an upstream URL,
# runs `designer add-seed data/designer stage1 <name> --from-url ...` so the
# seed is fetched + verified + given a stub recipe at add-seed time -- no
# upstream-resolver pass needed. The url + sha256 come from the recipe's
# sources.toml; version + license + description from its recipe.toml.
#
# Intree recipes with no upstream URL (filesystem, os-release, sysusers,
# hello) cannot be --from-url'd and are skipped; the first three are already
# seeded by `make seed-recipes` via --recipe-path.
#
# Idempotent: names already in the stage1 closure are skipped, because
# add-seed has no name-uniqueness guard and re-running would both re-fetch
# every tarball and duplicate targets. The skip needs sqlite3; without it
# every name is (re-)fetched and (re-)added.
#
# Run from anywhere; chdirs to the script's own directory (workspace root).

set -u

cd "$(dirname "$(readlink -f "$0")")"

DESIGNER="data/designer"
RECIPES="data/recipes/dev/recipes"
CLOSURE="stage1"
DESIGNER_BIN="target/debug/designer"

[ -x "$DESIGNER_BIN" ] || { echo "error: $DESIGNER_BIN not built -- run 'make build'" >&2; exit 1; }
[ -d "$RECIPES" ]      || { echo "error: no dev recipe registry at $RECIPES" >&2; exit 1; }

# Extract a scalar TOML value (`key = "value"` or `key = value`); empty if absent.
tomlval() { grep -m1 "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null | sed -e 's/^[^=]*=[[:space:]]*//' -e 's/^"//' -e 's/"$//' || true; }

names=()
for d in "$RECIPES"/*/; do
    [ -f "$d/recipe.toml" ] && names+=("$(basename "$d")")
done
[ "${#names[@]}" -gt 0 ] || { echo "error: no recipes with a recipe.toml under $RECIPES" >&2; exit 1; }

existing=""
if command -v sqlite3 >/dev/null 2>&1 && [ -f "$DESIGNER/journal.sqlite" ]; then
    existing="$(sqlite3 "$DESIGNER/journal.sqlite" \
        "SELECT t.name FROM targets t JOIN closures c ON t.closure_id = c.id WHERE c.name = '$CLOSURE';" 2>/dev/null || true)"
fi

added=0
present=0
nourl=0
failed=0
for name in $(printf '%s\n' "${names[@]}" | sort); do
    if printf '%s\n' "$existing" | grep -qxF "$name"; then
        present=$((present + 1))
        continue
    fi

    url="$(tomlval "$RECIPES/$name/sources.toml" url)"
    if [ -z "$url" ]; then
        echo "  - $name (no upstream url -- skipped)"
        nourl=$((nourl + 1))
        continue
    fi

    license="$(tomlval "$RECIPES/$name/recipe.toml" license_hint)"
    if [ -z "$license" ]; then
        echo "  ! $name (no license_hint in recipe.toml -- --from-url requires --license; skipped)" >&2
        failed=$((failed + 1))
        continue
    fi
    sha="$(tomlval "$RECIPES/$name/sources.toml" sha256)"
    version="$(tomlval "$RECIPES/$name/recipe.toml" version)"
    description="$(tomlval "$RECIPES/$name/recipe.toml" description)"

    args=(add-seed "$DESIGNER" "$CLOSURE" "$name" --from-url "$url" --license "$license")
    [ -n "$sha" ]         && args+=(--sha256 "$sha")
    [ -n "$version" ]     && args+=(--version "$version")
    [ -n "$description" ] && args+=(--description "$description")

    echo "  + $name ($version) <- $url"
    if "$DESIGNER_BIN" "${args[@]}"; then
        added=$((added + 1))
    else
        echo "  ! $name: add-seed failed" >&2
        failed=$((failed + 1))
    fi
done

echo
echo "summary: added=$added present=$present (already in closure) no-url=$nourl failed=$failed closure=$CLOSURE"
[ "$failed" -eq 0 ]
