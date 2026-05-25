#!/bin/bash
# TEMPORARY: assemble a stage0 sysroot by walking converted tar.zst
# packages in caller-supplied order and unpacking them into a
# directory.
#
# Usage: ./scripts/materialize.sh <target-dir> <recipe> [<recipe> ...]
#
# This exists only because compose-fhs.open_at is not yet operational
# (see ../docs/components/compose-fhs.md and STATUS.toml [blockers]).
# It is a documented hack with a sunset condition: once
# compose-fhs.open_at(state_root, target_root).install_closure(...)
# can produce a stage0 sysroot, this script is deleted.
#
# Caller's responsibility:
#   - Pass recipes in dependency order (no resolver here -- this is
#     the bootstrap layer below pkg-resolve).
#   - target_dir must not exist, or must exist and be empty.
#
# Script's responsibility:
#   - Verify each payload against hashes.toml before unpacking.
#     Catches a tampered out/ tree even if scripts/verify.sh has
#     not been run.
#   - Extract with --preserve-permissions so executable bits land
#     and the buildroot is usable as /.
#   - --no-same-owner: we are unprivileged. The sandbox userns maps
#     our uid to fake-root inside; what matters is that file modes
#     survive, not the on-disk owner.
#   - --xattrs / acl / selinux are not extracted -- they were not
#     captured in the tar payload either (convert-rpm.sh uses
#     --no-xattrs --no-acls --no-selinux), so this is just symmetry.

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <target-dir> <recipe> [<recipe> ...]" >&2
    exit 2
fi

target_dir="$1"
shift
recipes=("$@")

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
recipes_dir="${component_dir}/recipes"
out_dir="${component_dir}/out"
hashes_toml="${component_dir}/hashes.toml"

if [[ ! -f "${hashes_toml}" ]]; then
    echo "error: ${hashes_toml} missing; run 'make seed' (workspace root) first" >&2
    exit 1
fi

if [[ -e "${target_dir}" ]] && [[ -n "$(ls -A "${target_dir}" 2>/dev/null || true)" ]]; then
    echo "error: target directory exists and is not empty: ${target_dir}" >&2
    echo "       refuse to overwrite; pick a fresh path." >&2
    exit 1
fi
mkdir -p "${target_dir}"
target_abs=$(cd "${target_dir}" && pwd)

awk_get() {
    local key="$1" file="$2"
    awk -v key="${key}" '
        $0 ~ "^" key "[[:space:]]*=" {
            line = $0
            sub(/^[^=]*=[[:space:]]*/, "", line)
            sub(/^"/, "", line); sub(/".*/, "", line)
            print line
            exit
        }
    ' "${file}"
}

# Pull sha256+size for one recipe out of hashes.toml. Same awk shape
# as scripts/verify.sh.
hash_lookup() {
    local recipe="$1"
    awk -v section="[${recipe}]" '
        $0 == section { in_section = 1; next }
        /^\[/         { in_section = 0 }
        in_section && /^sha256[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"/, "")
            gsub(/".*/, "")
            sha = $0
        }
        in_section && /^size_bytes[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*/, "")
            size = $0
        }
        END { print sha, size }
    ' "${hashes_toml}"
}

unpacked=0
for recipe in "${recipes[@]}"; do
    recipe_path="${recipes_dir}/${recipe}.toml"
    if [[ ! -f "${recipe_path}" ]]; then
        echo "error: recipe not found: ${recipe_path}" >&2
        exit 1
    fi

    urlinux_name=$(awk_get urlinux_name "${recipe_path}")
    urlinux_version=$(awk_get urlinux_version "${recipe_path}")
    urlinux_release=$(awk_get urlinux_release "${recipe_path}")
    urlinux_arch=$(awk_get urlinux_arch "${recipe_path}")

    artifact_base="${urlinux_name}-${urlinux_version}-${urlinux_release}.${urlinux_arch}"
    payload_path="${out_dir}/${artifact_base}.tar.zst"

    if [[ ! -f "${payload_path}" ]]; then
        echo "error: payload missing for ${recipe}: ${payload_path}" >&2
        echo "       run: ./scripts/build.sh ${recipe}" >&2
        exit 1
    fi

    read -r pinned_sha pinned_size < <(hash_lookup "${recipe}")
    if [[ -z "${pinned_sha}" || -z "${pinned_size}" ]]; then
        echo "error: no hashes.toml entry for [${recipe}]" >&2
        exit 1
    fi

    actual_sha=$(sha256sum "${payload_path}" | awk '{print $1}')
    actual_size=$(stat -c '%s' "${payload_path}")
    if [[ "${actual_sha}" != "${pinned_sha}" || "${actual_size}" != "${pinned_size}" ]]; then
        echo "error: payload diverges from hashes.toml pin for ${recipe}" >&2
        echo "  payload  = ${payload_path}" >&2
        echo "  pinned   = ${pinned_sha} (${pinned_size} B)" >&2
        echo "  actual   = ${actual_sha} (${actual_size} B)" >&2
        exit 1
    fi

    # Empty-payload packages (fedora-release, glibc-minimal-langpack)
    # are a valid stage0 case: the payload is a 21-byte empty tar.zst.
    # tar -xpf on it is a no-op and exit 0.
    LC_ALL=C tar \
        --extract \
        --preserve-permissions \
        --no-same-owner \
        --no-xattrs --no-acls --no-selinux \
        --directory "${target_abs}" \
        --file "${payload_path}" \
        --use-compress-program='zstd --long --decompress --quiet'

    unpacked=$((unpacked + 1))
    printf '  unpacked %3d/%d  %s\n' "${unpacked}" "${#recipes[@]}" "${recipe}"
done

# Quick sanity: report the resulting tree size and top-level dirs so
# the caller can eyeball that something landed.
total_files=$(find "${target_abs}" -type f | wc -l)
total_dirs=$(find "${target_abs}" -type d | wc -l)
total_links=$(find "${target_abs}" -type l | wc -l)
total_bytes=$(du -sb "${target_abs}" | awk '{print $1}')
top_dirs=$(cd "${target_abs}" && find . -maxdepth 1 -mindepth 1 -printf '%f\n' | LC_ALL=C sort | paste -sd ' ')

echo
echo "materialized ${#recipes[@]} packages into ${target_abs}"
echo "  files:      ${total_files}"
echo "  dirs:       ${total_dirs}"
echo "  symlinks:   ${total_links}"
echo "  bytes:      ${total_bytes}"
echo "  top-level:  ${top_dirs}"
