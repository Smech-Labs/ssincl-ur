#!/bin/bash
# Build a stage0 Ur Project-format package from a pinned upstream Fedora
# RPM by transformational conversion (no compile step).
#
# Usage: ./scripts/build.sh <recipe-name>
#
# Where <recipe-name> matches recipes/<recipe-name>.toml.
#
# Pipeline:
#   1. Load recipes/<name>.toml.
#   2. Defense-in-depth: confirm the recipe's upstream_signed_by
#      matches FEDORA_43_FINGERPRINT pinned below.
#   3. Fetch upstream RPM into .rpm-cache/ if absent.
#   4. Verify sha256 against upstream_sha256.
#   5. Verify GPG signature: import keys/fedora-43.asc into a private
#      rpm keyring, run `rpmkeys -K`, require an "fingerprint: <FP>: OK"
#      line for the pinned fingerprint.
#   6. SOURCE_DATE_EPOCH := rpm BuildTime header.
#   7. Hand off to scripts/convert-rpm.sh which does the
#      transformation (rpm2cpio + deterministic tar.zst + manifest +
#      detached ed25519 signature).
#
# Output is byte-identical across builders for a fixed recipe +
# fixed upstream RPM. The N-times-byte-identical CI gate applies.
#
# See ../docs/design/build-assets.md for the lifecycle.

set -euo pipefail

# Verified 2026-05-14 against https://fedoraproject.org/fedora.gpg
# (UID "Fedora (43) <fedora-43-primary@fedoraproject.org>"). Do not
# edit without re-verifying from a trusted source.
FEDORA_43_FINGERPRINT="C6E7F081CF80E13146676E88829B606631645531"

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <recipe-name>" >&2
    exit 2
fi

recipe_name="$1"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
recipes_dir="${component_dir}/recipes"
out_dir="${component_dir}/out"
keys_dir="${component_dir}/keys"
rpm_cache="${component_dir}/.rpm-cache"

recipe_path="${recipes_dir}/${recipe_name}.toml"
if [[ ! -f "${recipe_path}" ]]; then
    echo "error: recipe not found: ${recipe_path}" >&2
    exit 1
fi

fedora_pubkey="${keys_dir}/fedora-43.asc"
if [[ ! -f "${fedora_pubkey}" ]]; then
    echo "error: pinned Fedora 43 public key missing: ${fedora_pubkey}" >&2
    exit 1
fi

if [[ ! -f "${keys_dir}/id_ed25519" || ! -f "${keys_dir}/id_ed25519.pub" ]]; then
    echo "error: stage0 signing keypair missing under ${keys_dir}/" >&2
    echo "       Generate one per ${keys_dir}/README.md." >&2
    exit 1
fi

# Pull recipe fields with a minimal awk slicer (same shape as
# scripts/verify.sh; the recipe schema is intentionally trivial).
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

upstream_name=$(awk_get upstream_name "${recipe_path}")
upstream_version=$(awk_get upstream_version "${recipe_path}")
upstream_url=$(awk_get upstream_url "${recipe_path}")
upstream_sha256=$(awk_get upstream_sha256 "${recipe_path}")
upstream_signed_by=$(awk_get upstream_signed_by "${recipe_path}")

for field in upstream_name upstream_version upstream_url upstream_sha256 upstream_signed_by; do
    if [[ -z "${!field}" ]]; then
        echo "error: recipe ${recipe_path} missing ${field}" >&2
        exit 1
    fi
done

# Defense in depth: the recipe must pin the same Fedora release-key
# fingerprint as the script. Mismatch means the recipe is targeting
# a different upstream than this script is authorized for.
if [[ "${upstream_signed_by}" != "${FEDORA_43_FINGERPRINT}" ]]; then
    echo "error: recipe upstream_signed_by (${upstream_signed_by})" >&2
    echo "       does not match FEDORA_43_FINGERPRINT (${FEDORA_43_FINGERPRINT})" >&2
    exit 1
fi

rpm_basename="${upstream_name}-${upstream_version}.x86_64.rpm"
rpm_path="${rpm_cache}/${rpm_basename}"
mkdir -p "${rpm_cache}" "${out_dir}"

if [[ ! -f "${rpm_path}" ]]; then
    echo "==> fetching ${upstream_url}"
    curl -fsSL -o "${rpm_path}.tmp" "${upstream_url}"
    mv -- "${rpm_path}.tmp" "${rpm_path}"
fi

actual_sha=$(sha256sum "${rpm_path}" | awk '{print $1}')
if [[ "${actual_sha}" != "${upstream_sha256}" ]]; then
    echo "error: upstream RPM sha256 mismatch" >&2
    echo "  expected = ${upstream_sha256}" >&2
    echo "  actual   = ${actual_sha}" >&2
    exit 1
fi
echo "==> sha256 OK: ${actual_sha}"

# Private rpm keyring for signature verification. Persists per
# component, not per build, but is hermetic (does not touch the
# host rpmdb).
rpmdb_dir="${component_dir}/.rpmdb"
if [[ ! -d "${rpmdb_dir}" ]]; then
    mkdir -p "${rpmdb_dir}"
    rpmkeys --dbpath="${rpmdb_dir}" --import "${fedora_pubkey}" >/dev/null
fi

verify_output=$(rpmkeys --dbpath="${rpmdb_dir}" -Kv "${rpm_path}" 2>&1)
expected_pattern="fingerprint: ${FEDORA_43_FINGERPRINT,,}: OK"
if ! grep -qF "${expected_pattern}" <<<"${verify_output}"; then
    echo "error: GPG signature verification failed for ${rpm_path}" >&2
    echo "  expected line containing: ${expected_pattern}" >&2
    echo "rpmkeys output:" >&2
    echo "${verify_output}" >&2
    exit 1
fi
echo "==> GPG OK (${FEDORA_43_FINGERPRINT})"

# SOURCE_DATE_EPOCH comes from the RPM BuildTime header so that
# the conversion is reproducible for a fixed upstream RPM but does
# not require an out-of-band epoch.
build_time=$(rpm -qp --qf '%{BUILDTIME}' "${rpm_path}")
if [[ -z "${build_time}" || "${build_time}" == "(none)" ]]; then
    echo "error: could not read BuildTime header from ${rpm_path}" >&2
    exit 1
fi
export SOURCE_DATE_EPOCH="${build_time}"
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export TZ=UTC

echo "==> SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
echo "==> handing off to convert-rpm.sh"
"${script_dir}/convert-rpm.sh" "${rpm_path}" "${recipe_path}" "${out_dir}"
