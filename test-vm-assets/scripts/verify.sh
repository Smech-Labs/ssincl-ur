#!/bin/bash
# Verify a built artifact against the pinned hash in hashes.toml.
#
# Usage: ./scripts/verify.sh <artifact-name>
#
# Exits 0 if the artifact matches the pin, 1 if it diverges, 2 if the
# artifact has not been built, 3 if the artifact has no pin yet (first
# build still pending; see ../docs/design/build-assets.md).

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <artifact-name>" >&2
    exit 2
fi

artifact="$1"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
hashes_toml="${component_dir}/hashes.toml"
out_dir="${component_dir}/out"

case "${artifact}" in
    fedora-x86_64-qcow2) qcow2_basename="fedora-x86_64-qcow2.qcow2" ;;
    *)
        echo "error: unknown artifact name: ${artifact}" >&2
        echo "supported: fedora-x86_64-qcow2" >&2
        exit 2
        ;;
esac

artifact_path="${out_dir}/${qcow2_basename}"
if [[ ! -f "${artifact_path}" ]]; then
    echo "error: artifact not built: ${artifact_path}" >&2
    echo "run: ./scripts/build.sh ${artifact}" >&2
    exit 2
fi

# Pull the [artifact-name] block out of hashes.toml. The schema lives
# in docs/design/build-assets.md; we parse the two fields we need with
# awk to avoid pulling in a TOML library.
read -r pinned_sha pinned_size < <(
    awk -v section="[${artifact}]" '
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
    echo "warning: no pinned hash for [${artifact}] in ${hashes_toml}" >&2
    echo "first build is not yet pinned; computed values:" >&2
    actual_sha=$(sha256sum "${artifact_path}" | awk '{print $1}')
    actual_size=$(stat -c '%s' "${artifact_path}")
    echo "  sha256     = \"${actual_sha}\"" >&2
    echo "  size_bytes = ${actual_size}" >&2
    exit 3
fi

actual_sha=$(sha256sum "${artifact_path}" | awk '{print $1}')
actual_size=$(stat -c '%s' "${artifact_path}")

ok=1
if [[ "${actual_sha}" != "${pinned_sha}" ]]; then
    echo "FAIL sha256:     expected ${pinned_sha}" >&2
    echo "                 actual   ${actual_sha}" >&2
    ok=0
fi
if [[ "${actual_size}" != "${pinned_size}" ]]; then
    echo "FAIL size_bytes: expected ${pinned_size}" >&2
    echo "                 actual   ${actual_size}" >&2
    ok=0
fi

if (( ok == 0 )); then
    exit 1
fi

echo "OK ${artifact} matches pin (sha256 ${actual_sha}, ${actual_size} bytes)"
