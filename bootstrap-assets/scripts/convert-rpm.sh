#!/bin/bash
# Convert a verified upstream RPM to a urlinux-format
# tar.zst + manifest + detached ed25519 signature. Called by
# scripts/build.sh once the RPM sha256 and GPG signature have been
# verified and SOURCE_DATE_EPOCH is set from the RPM BuildTime.
#
# Usage: ./scripts/convert-rpm.sh <rpm-path> <recipe-path> <out-dir>
#
# Deterministic by construction:
#   - rpm2cpio is a pure transform of RPM payload bytes.
#   - cpio extraction is followed by re-archival with
#     `tar --sort=name --owner=0 --group=0 --numeric-owner
#          --mtime=@$SOURCE_DATE_EPOCH --format=ustar
#          --no-xattrs --no-acls --no-selinux`.
#   - Compression: `zstd --long -19` (fixed level).
#   - Manifest: [[files]] sorted by path; per-file sha256 in that order.
#   - SOURCE_DATE_EPOCH is the RPM BuildTime header (set by caller).
#
# Output:
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.tar.zst
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.manifest
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.manifest.sig
#
# The .manifest is a pkg-format-compatible TOML manifest. The
# [signature] block names the stage0 public key but pins value to
# zero; the real signature is the detached .manifest.sig file
# (raw 64-byte ed25519 over the manifest bytes). Reconciling with
# pkg-format's canonical-bytes signing protocol is a separate step
# on the implementing -> mvp path.

set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <rpm-path> <recipe-path> <out-dir>" >&2
    exit 2
fi

rpm_path="$1"
recipe_path="$2"
out_dir="$3"

for arg in "${rpm_path}" "${recipe_path}"; do
    if [[ ! -f "${arg}" ]]; then
        echo "error: not a file: ${arg}" >&2
        exit 1
    fi
done

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    echo "error: SOURCE_DATE_EPOCH must be set by the caller" >&2
    exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
keys_dir="${component_dir}/keys"

awk_get() {
    local key="$1" file="$2"
    awk -v key="${key}" '
        $0 ~ "^" key "[[:space:]]*=" {
            gsub(/.*=[[:space:]]*"|".*/, "")
            print
            exit
        }
    ' "${file}"
}

urlinux_name=$(awk_get urlinux_name "${recipe_path}")
urlinux_version=$(awk_get urlinux_version "${recipe_path}")
urlinux_release=$(awk_get urlinux_release "${recipe_path}")
urlinux_arch=$(awk_get urlinux_arch "${recipe_path}")

for field in urlinux_name urlinux_version urlinux_release urlinux_arch; do
    if [[ -z "${!field}" ]]; then
        echo "error: recipe ${recipe_path} missing ${field}" >&2
        exit 1
    fi
done

# release in the manifest is an integer in the pkg-format schema.
# stage0 imports use a non-numeric tag (e.g. "stage0.1") in the
# recipe; map that to a deterministic integer here by stripping
# the "stage0." prefix.
release_int="${urlinux_release#stage0.}"
if ! [[ "${release_int}" =~ ^[0-9]+$ ]]; then
    echo "error: cannot map urlinux_release='${urlinux_release}' to integer" >&2
    echo "       expected the form stage0.<N>" >&2
    exit 1
fi

artifact_base="${urlinux_name}-${urlinux_version}-${urlinux_release}.${urlinux_arch}"
payload_path="${out_dir}/${artifact_base}.tar.zst"
manifest_path="${out_dir}/${artifact_base}.manifest"
sig_path="${manifest_path}.sig"

stage_dir=$(mktemp -d -p "${out_dir}" ".stage-${urlinux_name}.XXXXXX")
trap 'rm -rf "${stage_dir}"' EXIT

echo "==> rpm2cpio -> ${stage_dir}"
(
    cd "${stage_dir}"
    rpm2cpio "${rpm_path}" | cpio -idm --quiet
)

# License pulled from RPM header. Pass-through; recalibration vs
# strict SPDX happens in autobuilder-license downstream.
spdx=$(rpm -qp --qf '%{LICENSE}' "${rpm_path}")
if [[ -z "${spdx}" || "${spdx}" == "(none)" ]]; then
    echo "error: RPM has no LICENSE header: ${rpm_path}" >&2
    exit 1
fi

# Walk the stage tree in path-sorted order. cpio extracts each
# path as ./usr/... (relative); we re-anchor to /usr/... in the
# manifest.
manifest_files=$(mktemp)
(
    cd "${stage_dir}"
    find . -mindepth 1 \( -type f -o -type l -o -type d \) -printf '%P\n' \
        | LC_ALL=C sort > "${manifest_files}.paths"
)

> "${manifest_files}"
while IFS= read -r rel; do
    abs="/${rel}"
    full="${stage_dir}/${rel}"
    if [[ -L "${full}" ]]; then
        target=$(readlink -- "${full}")
        printf '[[files]]\npath   = "%s"\ntype   = "symlink"\ntarget = "%s"\n\n' \
            "${abs}" "${target}" >> "${manifest_files}"
    elif [[ -d "${full}" ]]; then
        mode=$(stat -c '%a' -- "${full}")
        printf -v mode_str '%04d' "${mode}"
        printf '[[files]]\npath = "%s"\ntype = "directory"\nmode = "%s"\n\n' \
            "${abs}" "${mode_str}" >> "${manifest_files}"
    elif [[ -f "${full}" ]]; then
        mode=$(stat -c '%a' -- "${full}")
        printf -v mode_str '%04d' "${mode}"
        size=$(stat -c '%s' -- "${full}")
        sha=$(sha256sum -- "${full}" | awk '{print $1}')
        printf '[[files]]\npath   = "%s"\ntype   = "regular"\nmode   = "%s"\nsha256 = "%s"\nsize   = %s\n\n' \
            "${abs}" "${mode_str}" "${sha}" "${size}" >> "${manifest_files}"
    else
        echo "error: unsupported file type at ${full}" >&2
        exit 1
    fi
done < "${manifest_files}.paths"

echo "==> tar + zstd -> ${payload_path}"
(
    cd "${stage_dir}"
    LC_ALL=C tar \
        --sort=name \
        --owner=0 --group=0 --numeric-owner \
        --mtime="@${SOURCE_DATE_EPOCH}" \
        --format=ustar \
        --no-xattrs --no-acls --no-selinux \
        --no-recursion \
        --files-from "${manifest_files}.paths" \
        --create
) | zstd --quiet --long -19 -o "${payload_path}.tmp"
mv -- "${payload_path}.tmp" "${payload_path}"

payload_sha=$(sha256sum "${payload_path}" | awk '{print $1}')
payload_size=$(stat -c '%s' "${payload_path}")

# Extract stage0 public key bytes (32 bytes raw ed25519) for the
# manifest's [signature].public_key field. PKCS#8 PEM -> DER ->
# strip 12-byte ASN.1 prefix to expose the raw 32-byte point.
pubkey_hex=$(openssl pkey -in "${keys_dir}/id_ed25519.pub" -pubin -outform DER \
    | tail -c 32 | xxd -p -c 64)
if [[ ${#pubkey_hex} -ne 64 ]]; then
    echo "error: could not extract 32-byte ed25519 public key from ${keys_dir}/id_ed25519.pub" >&2
    exit 1
fi

echo "==> manifest -> ${manifest_path}"
{
    printf '[package]\n'
    printf 'name    = "%s"\n' "${urlinux_name}"
    printf 'subpkg  = "main"\n'
    printf 'version = "%s"\n' "${urlinux_version}"
    printf 'release = %s\n' "${release_int}"
    printf 'arch    = "%s"\n' "${urlinux_arch}"
    printf '\n'
    printf '[payload]\n'
    printf 'sha256    = "%s"\n' "${payload_sha}"
    printf 'size      = %s\n' "${payload_size}"
    printf 'algorithm = "tar.zst"\n'
    printf '\n'
    printf '[deps.requires]\n\n'
    printf '[deps.provides]\n\n'
    printf '[deps.conflicts]\n\n'
    printf '[multi-installable]\n'
    printf 'enabled = false\n\n'
    printf '[drops.sysusers]\n\n'
    printf '[drops.tmpfiles]\n\n'
    printf '[drops.preset]\n\n'
    printf '[license]\n'
    printf 'spdx  = "%s"\n' "${spdx}"
    printf 'files = []\n\n'
    cat "${manifest_files}"
    printf '[signature]\n'
    printf 'algorithm  = "ed25519"\n'
    printf 'public_key = "%s"\n' "${pubkey_hex}"
    printf 'value      = "%s"\n' "$(printf '00%.0s' {1..64})"
} > "${manifest_path}.tmp"
mv -- "${manifest_path}.tmp" "${manifest_path}"

rm -f "${manifest_files}" "${manifest_files}.paths"

echo "==> detached ed25519 signature -> ${sig_path}"
openssl pkeyutl -sign -inkey "${keys_dir}/id_ed25519" -rawin \
    -in "${manifest_path}" -out "${sig_path}.tmp"
mv -- "${sig_path}.tmp" "${sig_path}"

manifest_sha=$(sha256sum "${manifest_path}" | awk '{print $1}')
manifest_size=$(stat -c '%s' "${manifest_path}")
echo
echo "artifact:     ${artifact_base}"
echo "payload:      ${payload_path}"
echo "  sha256:     ${payload_sha}"
echo "  size_bytes: ${payload_size}"
echo "manifest:     ${manifest_path}"
echo "  sha256:     ${manifest_sha}"
echo "  size_bytes: ${manifest_size}"
echo "signature:    ${sig_path}"
