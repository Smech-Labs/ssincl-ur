#!/bin/bash
# Build a test-vm-assets artifact by name.
#
# Usage: ./scripts/build.sh <artifact-name>
#
# Currently supported names:
#   fedora-x86_64-qcow2
#
# The build runs mkosi against recipes/<recipe>/ to produce a raw disk
# image, then converts it to qcow2 with deterministic qemu-img options.
# Output lands in out/<artifact-name>.qcow2.
#
# See ../docs/design/build-assets.md for the lifecycle.

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <artifact-name>" >&2
    exit 2
fi

artifact="$1"

# Resolve repo paths relative to this script so the build works from
# any cwd.
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
out_dir="${component_dir}/out"
mkdir -p "${out_dir}"

case "${artifact}" in
    fedora-x86_64-qcow2)
        recipe_dir="${component_dir}/recipes/fedora-x86_64"
        raw_basename="fedora-x86_64.raw"
        qcow2_basename="fedora-x86_64-qcow2.qcow2"
        ;;
    *)
        echo "error: unknown artifact name: ${artifact}" >&2
        echo "supported: fedora-x86_64-qcow2" >&2
        exit 2
        ;;
esac

if [[ ! -d "${recipe_dir}" ]]; then
    echo "error: recipe directory missing: ${recipe_dir}" >&2
    exit 1
fi

# Deterministic timestamps. Matches the SourceDateEpoch in mkosi.conf;
# keep them in lockstep when bumping.
export SOURCE_DATE_EPOCH=1767225600
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export TZ=UTC

stage_dir="${out_dir}/.stage-${artifact}"
rm -rf "${stage_dir}"
mkdir -p "${stage_dir}"

echo "==> mkosi build: ${recipe_dir}"
(
    cd "${recipe_dir}"
    mkosi \
        --force \
        --output-directory "${stage_dir}" \
        --workspace-directory "${stage_dir}/.workspace" \
        --cache-directory "${out_dir}/.mkosi-cache" \
        build
)

raw_path="${stage_dir}/${raw_basename}"
if [[ ! -f "${raw_path}" ]]; then
    echo "error: expected raw output not found: ${raw_path}" >&2
    echo "stage directory contents:" >&2
    ls -la "${stage_dir}" >&2
    exit 1
fi

# Deterministic raw -> qcow2 conversion. Fixed cluster size and
# compression so the output is byte-identical across builders.
qcow2_path="${out_dir}/${qcow2_basename}"
echo "==> qemu-img convert -> ${qcow2_path}"
qemu-img convert \
    -f raw \
    -O qcow2 \
    -c \
    -o cluster_size=65536,compression_type=zlib,preallocation=off,lazy_refcounts=off \
    "${raw_path}" \
    "${qcow2_path}.tmp"
mv -- "${qcow2_path}.tmp" "${qcow2_path}"

# Stage cleanup; cache stays in out/.mkosi-cache (gitignored).
rm -rf "${stage_dir}"

size_bytes=$(stat -c '%s' "${qcow2_path}")
sha256=$(sha256sum "${qcow2_path}" | awk '{print $1}')

echo
echo "artifact:    ${artifact}"
echo "path:        ${qcow2_path}"
echo "size_bytes:  ${size_bytes}"
echo "sha256:      ${sha256}"

max_size=$((2 * 1024 * 1024 * 1024))
if (( size_bytes > max_size )); then
    echo "error: artifact exceeds 2 GiB cap (${size_bytes} bytes)" >&2
    exit 1
fi
