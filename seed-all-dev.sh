#!/bin/bash
# Queue every package in the dev recipe registry as a stage1 seed.
#
# Runs `designer add-seed data/designer stage1 <name>` for each recipe
# under data/recipes/dev/recipes/ that has a recipe.toml. Unlike the
# Makefile's `seed-suggest` (a curated name-only floor), this seeds the
# WHOLE dev registry as-is.
#
# Idempotent: names already in the stage1 closure are skipped, because
# add-seed has no name-uniqueness guard and re-running would duplicate
# targets. The skip needs sqlite3; without it every name is (re-)added.
#
# Run from anywhere; chdirs to the script's own directory (workspace root).

set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

DESIGNER="data/designer"
RECIPES="data/recipes/dev/recipes"
CLOSURE="stage1"
DESIGNER_BIN="target/debug/designer"

[ -x "$DESIGNER_BIN" ] || { echo "error: $DESIGNER_BIN not built -- run 'make build'" >&2; exit 1; }
[ -d "$RECIPES" ]      || { echo "error: no dev recipe registry at $RECIPES" >&2; exit 1; }

names=()
for d in "$RECIPES"/*/; do
    [ -f "$d/recipe.toml" ] && names+=("$(basename "$d")")
done

if [ "${#names[@]}" -eq 0 ]; then
    echo "error: no recipes with a recipe.toml under $RECIPES -- nothing to seed" >&2
    exit 1
fi

existing=""
if command -v sqlite3 >/dev/null 2>&1 && [ -f "$DESIGNER/journal.sqlite" ]; then
    existing="$(sqlite3 "$DESIGNER/journal.sqlite" \
        "SELECT t.name FROM targets t JOIN closures c ON t.closure_id = c.id WHERE c.name = '$CLOSURE';" 2>/dev/null || true)"
fi

added=0
skipped=0
for name in $(printf '%s\n' "${names[@]}" | sort); do
    if printf '%s\n' "$existing" | grep -qxF "$name"; then
        skipped=$((skipped + 1))
        continue
    fi
    "$DESIGNER_BIN" add-seed "$DESIGNER" "$CLOSURE" "$name" >/dev/null
    echo "  + $name"
    added=$((added + 1))
done

echo
echo "summary: added=$added skipped=$skipped (already present) closure=$CLOSURE source=$RECIPES"
