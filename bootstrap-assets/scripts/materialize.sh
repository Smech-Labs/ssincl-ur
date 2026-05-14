#!/bin/bash
# TEMPORARY: assemble a stage0 sysroot by walking converted tar.zst
# packages in dependency order and unpacking them into a directory.
#
# Usage: ./scripts/materialize.sh <target-dir> <recipe> [<recipe> ...]
#
# This exists only because compose-fhs.open_at is not yet operational
# (see ../docs/components/compose-fhs.md and STATUS.toml [blockers]).
# It is a documented hack with a sunset condition: once
# compose-fhs.open_at(state_root, target_root).install_closure(...)
# can produce a stage0 sysroot, this script is deleted.
#
# This path deliberately does NOT:
#   - resolve dependencies (caller passes recipes in order),
#   - record install transactions in pkg-state,
#   - update any system database.
#
# It DOES:
#   - verify each artifact against hashes.toml before unpacking,
#   - unpack with `tar --no-same-owner --no-same-permissions` so the
#     directory ends up owned by the invoking user,
#   - refuse to overwrite an existing target_dir that is non-empty.

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <target-dir> <recipe> [<recipe> ...]" >&2
    exit 2
fi

target_dir="$1"
shift

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"

if [[ -e "${target_dir}" ]] && [[ -n "$(ls -A "${target_dir}" 2>/dev/null || true)" ]]; then
    echo "error: target directory exists and is not empty: ${target_dir}" >&2
    echo "       refuse to overwrite; pick a fresh path." >&2
    exit 1
fi
mkdir -p "${target_dir}"

# TODO(implementing): implement the per-recipe unpack loop. Locked
# semantics above; lands with the first end-to-end stage0
# materialization.
echo "bootstrap-assets/scripts/materialize.sh: not yet implemented" >&2
echo "  target_dir = ${target_dir}" >&2
echo "  recipes    = $*" >&2
echo "  component  = ${component_dir}" >&2
exit 99
