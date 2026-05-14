#!/bin/bash
# Verify a built stage0 artifact against the pinned hash in
# hashes.toml.
#
# Usage: ./scripts/verify.sh <recipe-name>
#
# Exits 0 if the artifact matches the pin, 1 if it diverges, 2 if
# the artifact has not been built, 3 if no pin exists yet (first
# build pending; see ../docs/design/build-assets.md).
#
# Mirrors test-vm-assets/scripts/verify.sh; the awk-based TOML
# slicer is deliberately the same so both components share a
# parsing contract.

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <recipe-name>" >&2
    exit 2
fi

recipe_name="$1"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
hashes_toml="${component_dir}/hashes.toml"
recipe_path="${component_dir}/recipes/${recipe_name}.toml"
out_dir="${component_dir}/out"

if [[ ! -f "${recipe_path}" ]]; then
    echo "error: recipe not found: ${recipe_path}" >&2
    exit 2
fi

# Pull urlinux_{name,version,release,arch} out of the recipe to
# compute the artifact filename. Same minimal-awk parser as
# elsewhere; we accept only the documented recipe schema.
read -r r_name r_version r_release r_arch < <(
    awk '
        /^urlinux_name[[:space:]]*=/     { gsub(/.*=[[:space:]]*"|".*/, ""); name = $0 }
        /^urlinux_version[[:space:]]*=/  { gsub(/.*=[[:space:]]*"|".*/, ""); ver = $0 }
        /^urlinux_release[[:space:]]*=/  { gsub(/.*=[[:space:]]*"|".*/, ""); rel = $0 }
        /^urlinux_arch[[:space:]]*=/     { gsub(/.*=[[:space:]]*"|".*/, ""); arch = $0 }
        END { print name, ver, rel, arch }
    ' "${recipe_path}"
)

if [[ -z "${r_name}" || -z "${r_version}" || -z "${r_release}" || -z "${r_arch}" ]]; then
    echo "error: recipe ${recipe_path} is missing one of urlinux_{name,version,release,arch}" >&2
    exit 2
fi

artifact_basename="${r_name}-${r_version}-${r_release}.${r_arch}.tar.zst"
artifact_path="${out_dir}/${artifact_basename}"

if [[ ! -f "${artifact_path}" ]]; then
    echo "error: artifact not built: ${artifact_path}" >&2
    echo "run: ./scripts/build.sh ${recipe_name}" >&2
    exit 2
fi

read -r pinned_sha pinned_size < <(
    awk -v section="[${recipe_name}]" '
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
)

if [[ -z "${pinned_sha}" || -z "${pinned_size}" ]]; then
    echo "warning: no pinned hash for [${recipe_name}] in ${hashes_toml}" >&2
    echo "first build is not yet pinned; computed values:" >&2
    actual_sha=$(sha256sum "${artifact_path}" | awk '{print $1}')
    actual_size=$(stat -c '%s' "${artifact_path}")
    echo "  sha256     = \"${actual_sha}\"" >&2
    echo "  size_bytes = ${actual_size}" >&2
    exit 3
fi

actual_sha=$(sha256sum "${artifact_path}" | awk '{print $1}')
actual_size=$(stat -c '%s' "${artifact_path}")

if [[ "${actual_sha}" != "${pinned_sha}" || "${actual_size}" != "${pinned_size}" ]]; then
    echo "error: artifact diverges from pin" >&2
    echo "  recipe   = ${recipe_name}" >&2
    echo "  artifact = ${artifact_path}" >&2
    echo "  pinned   sha256 = ${pinned_sha}  size = ${pinned_size}" >&2
    echo "  actual   sha256 = ${actual_sha}  size = ${actual_size}" >&2
    exit 1
fi

echo "ok: ${recipe_name} matches pin (${actual_sha}, ${actual_size} bytes)"
