#!/bin/bash
# Convert every recipe under recipes/ via scripts/build.sh, then
# rewrite hashes.toml with one entry per resulting payload.
#
# Usage:
#   ./scripts/build-all.sh
#
# Behavior:
# - Iterates recipes/*.toml in path-sorted order.
# - Runs scripts/build.sh <recipe> per entry; stderr per recipe is
#   captured to .build-logs/<recipe>.log so a failure does not lose
#   diagnostics in a 200-package run.
# - Does not fail-fast: a single recipe's failure is recorded and
#   the loop continues. Final exit code is 0 iff every recipe
#   succeeded.
# - After all recipes run, hashes.toml is rewritten from scratch:
#   one [<recipe>] block per successful conversion, in path-sorted
#   order. Recipes that failed have no hashes.toml entry.
#
# Exit codes:
#   0  every recipe converted; hashes.toml fully pinned
#   1  at least one recipe failed; partial hashes.toml emitted
#   2  bad invocation

set -euo pipefail

if [[ $# -ne 0 ]]; then
    echo "usage: $0  (no arguments)" >&2
    exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
recipes_dir="${component_dir}/recipes"
out_dir="${component_dir}/out"
logs_dir="${component_dir}/.build-logs"
hashes_toml="${component_dir}/hashes.toml"

mkdir -p "${out_dir}" "${logs_dir}"

mapfile -t recipes < <(
    find "${recipes_dir}" -maxdepth 1 -name '*.toml' -printf '%f\n' \
        | LC_ALL=C sort
)

if [[ ${#recipes[@]} -eq 0 ]]; then
    echo "error: no recipes found under ${recipes_dir}" >&2
    exit 1
fi

ok=()
failed=()

echo "==> building ${#recipes[@]} recipes"
for recipe_file in "${recipes[@]}"; do
    name="${recipe_file%.toml}"
    log_path="${logs_dir}/${name}.log"
    if "${script_dir}/build.sh" "${name}" > "${log_path}" 2>&1; then
        echo "  ok   ${name}"
        ok+=("${name}")
    else
        echo "  FAIL ${name}  (see ${log_path})"
        failed+=("${name}")
    fi
done

# Rewrite hashes.toml. One [<name>] block per successful conversion,
# in path-sorted order. Header comment matches the prior shape.
{
    printf '# Pinned sha256 + size + recipe pointer for each artifact this\n'
    printf '# component produces. Regenerated wholesale by\n'
    printf '# scripts/build-all.sh; do not hand-edit.\n'
    printf '#\n'
    printf '# Schema lives in ../docs/design/build-assets.md.\n\n'

    awk_get() {
        awk -v key="$1" '
            $0 ~ "^" key "[[:space:]]*=" {
                line = $0
                sub(/^[^=]*=[[:space:]]*/, "", line)
                sub(/^"/, "", line); sub(/".*/, "", line)
                print line
                exit
            }
        ' "$2"
    }

    for name in "${ok[@]}"; do
        recipe_path="${recipes_dir}/${name}.toml"
        urlinux_name=$(awk_get urlinux_name "${recipe_path}")
        urlinux_version=$(awk_get urlinux_version "${recipe_path}")
        urlinux_release=$(awk_get urlinux_release "${recipe_path}")
        urlinux_arch=$(awk_get urlinux_arch "${recipe_path}")
        artifact_base="${urlinux_name}-${urlinux_version}-${urlinux_release}.${urlinux_arch}"
        payload="${out_dir}/${artifact_base}.tar.zst"
        if [[ ! -f "${payload}" ]]; then
            echo "warning: ${name} reported ok but ${payload} is missing" >&2
            continue
        fi
        sha=$(sha256sum "${payload}" | awk '{print $1}')
        size=$(stat -c '%s' "${payload}")
        printf '[%s]\n' "${name}"
        printf 'sha256       = "%s"\n' "${sha}"
        printf 'size_bytes   = %s\n' "${size}"
        printf 'recipe       = "recipes/%s.toml"\n' "${name}"
        printf 'generated_by = "scripts/build.sh"\n\n'
    done
} > "${hashes_toml}.tmp"
mv -- "${hashes_toml}.tmp" "${hashes_toml}"

echo
echo "summary:"
echo "  ok:     ${#ok[@]}"
echo "  failed: ${#failed[@]}"
echo "  hashes: ${hashes_toml}"
if [[ ${#failed[@]} -gt 0 ]]; then
    echo
    echo "failed recipes:"
    for name in "${failed[@]}"; do
        echo "  ${name}  (log: ${logs_dir}/${name}.log)"
    done
    exit 1
fi
